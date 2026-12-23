# Private Workflow

Use this guide on a controller with approved private configuration. For a public
checkout, follow [Getting Started](getting-started.md) instead.

**Before running anything:** use a fresh shell per environment. Verify the
inventory graph, target scope and service lifecycle. The default Make playbook
is `site.yml`. Dev full-site runs are blocked; earlier plays can still change
hosts. See [Full Site Runs](operator-runbook.md#full-site-runs).

For the full command sequence, including `platform-infra` handoff, per-environment bring-up order, service smoke checks, and GitLab root password handling, see [Operator Runbook](operator-runbook.md).

`platform-config` is public. It contains Ansible code, safe examples, helper scripts, and documentation only.

Real non-secret environment configuration belongs in the sibling private repository:

```text
../platform-private/config/
```

## Boundary

Public `platform-config` may contain:

- roles
- playbooks
- helper scripts
- safe `.example` inventories and variables
- non-secret defaults
- documentation

Private `platform-private/config` contains real non-secret operational inputs:

- real inventories
- real `group_vars` and `host_vars`
- private hostnames or IPs when sensitive
- SSH user and connection details
- CA certificates
- access policies
- optional `container.hostaliases` entries in `hostname:IPv4` form for private
  names required by development-container controller checks

Local outside-Git config contains secret material such as real admin kubeconfigs, token files, vault password files, and private keys:

```text
~/.config/platform-infrastructure/config/
```

Do not commit real inventories, kubeconfigs, tokens, passwords, private keys, private certificates, private host configuration, or vault password files to `platform-config`.

## Expected Layout

```text
platform-private/
  config/
    container.hostaliases
    homelab.ansible.env
    dev.ansible.env
    inventories/
      homelab/
        hosts.yml
        group_vars/
        host_vars/
      dev/
        hosts.yml
        group_vars/
        host_vars/
    files/
      k8s-bastion/
        homelab/
          access-policy.yaml
          ca.crt
        dev/
          access-policy.yaml
          ca.crt

~/.config/platform-infrastructure/
  config/
    k8s-bastion/
      homelab/
        admin.kubeconfig
      dev/
        admin.kubeconfig
```

Start from the [environment templates](../examples/private-config/README.md).
The `*.ansible.env` files set paths and environment selection only. They are
sourced as shell code; review each file before use. Keep secret values out.

## Environment Files

Run Make from the repository root on the workstation. Use the matching
[dev](../examples/private-config/dev.ansible.env.example) or
[homelab](../examples/private-config/homelab.ansible.env.example) file in
`../platform-private/config/` without its `.example` suffix.

| Setting | Where it applies |
| --- | --- |
| `ENV`, `ENV_FILE`, `INVENTORY` | Make selects the environment (default `homelab`), checks that both files exist on the workstation and passes the inventory with `-i`. Both paths must also resolve inside the container. |
| `PLATFORM_CONFIG_PRIVATE_ROOT` | Host path to the **private repository** mounted at `/platform-private` by the development wrapper. Set before launching it. |
| `PLATFORM_PRIVATE_CONFIG_ROOT` | Path to the **config directory** used by the templates in the shell sourcing them. From `/workspace`, the default `../platform-private/config` resolves inside the container. |
| `PLATFORM_INFRASTRUCTURE_CONFIG_DIR` | Controller-visible location of outside-Git inputs. The wrapper mounts the host secret root read-only under the container home. |

Make sources the file inside the container. An exported host variable is not
automatically forwarded by the wrapper. For custom layouts verify both views.

## Helper Scripts

Use the Make targets below for normal validation. If using the legacy helpers
inside `make shell`, inventory selection is, in descending priority:

1. Leading `-i PATH` or `--inventory PATH` on `scripts/run-homelab.sh` and
   `scripts/run-dev.sh`; the first positional path on `scripts/ansible-ping.sh`.
2. A nonempty caller `PLATFORM_CONFIG_INVENTORY`.
3. The value in the sourced environment file, if present. Override its location
   with `PLATFORM_CONFIG_ENV_FILE` inside the container.
4. The environment's default private `hosts.yml`.

Use a fresh shell when switching environments. The helpers refuse to reuse
an inventory if the caller's `PLATFORM_CONFIG_ENVIRONMENT` conflicts with
the selected environment. A leading explicit path supersedes that inherited
inventory. The `run-*` scripts also reject a loaded environment name that
disagrees with the script. These checks cannot identify an unlabeled or
incorrectly labeled inventory. Inspect the graph before use and never append
additional inventory arguments.

The ping helper uses `PLATFORM_CONFIG_ENVIRONMENT` (default `homelab`) to
locate the env file and contacts **all hosts** by default. Both `run-*` scripts execute
the entire site unless constrained; a bare invocation applies changes. Avoid
`run-dev.sh` while combined monitoring is blocked. Use the
[operation catalog](operations/README.md) for guarded service actions.

## OpenBao Without DNS

DNS infrastructure is optional for OpenBao; the service hostname and its TLS
identity are required. Keep `openbao_service_dns` set to the reviewed service
hostname present in the certificate's DNS SANs. Static host mappings change
address resolution, not certificate identity or CA trust. For VIP qualification,
the service name must resolve only to the configured VIP from the machine
running the probe. By default this is the controller or CI job. With
[SSH worker probes](../roles/openbao_haproxy/README.md#ssh-worker-probes)
verify resolution, routing and pinned trust on the selected RKE2 worker.

Use the existing mechanism for each resolution context, with real values kept
in private configuration. The examples below use the SAN service hostname
`bao.example.invalid` and documentation-only VIP `192.0.2.86`:

1. **Development-container controller:** put one whitespace-free `hostname:IPv4`
   mapping per line in `../platform-private/config/container.hostaliases`:

   ```text
   bao.example.invalid:192.0.2.86
   ```

   `scripts/in-container` reads this optional file in its development profile
   and passes the mappings to Podman. For a different file, export its host-side
   path **before launching** the wrapper or Make target:

   ```bash
   export PLATFORM_CONFIG_CONTAINER_HOST_ALIASES_FILE="$PWD/../platform-private/config/container.hostaliases"
   ./scripts/in-container getent ahostsv4 bao.example.invalid
   ```

   Setting the variable inside an already-running container, or in an env file
   sourced only after launch, is too late. The sanitized test profile does not
   load private aliases.

2. **GitLab Runner Docker jobs, helpers, and services:** set the existing private
   Runner variable; these containers do not inherit the manager host's
   `/etc/hosts`:

   ```yaml
   gitlab_runner_docker_extra_hosts:
     - bao.example.invalid:192.0.2.86
   ```

   Append to the existing list and preserve its other mappings. Direct-node
   health/status checks also need every canonical node DNS name mapped to its
   reviewed service address. These checks run in the CI job when delegated to
   `localhost`; target-host mappings and SSH success do not satisfy this gate.

   For an existing registration, use the reviewed
   [in-place static-host update](../roles/gitlab_runner/README.md#update-existing-static-host-mappings)
   while the Runner is paused and idle, preserving its token and all other
   fields. Match inventory and the complete registered contract, keep
   `gitlab_runner_force_register: false`, and qualify a newly created job.
   Inventory alone does not update existing TOML; ordinary convergence still
   rejects drift. Controlled force registration remains a separate migration
   route, not a prerequisite for an alias-only correction.

3. **Managed hosts:** use private `platform_host_aliases` entries with `address`
   and `names` through the `common` role for host-local `/etc/hosts` resolution,
   including required canonical node names. This is separate from controller
   and Docker job mappings; it does not configure either container context.

Keep public alias defaults empty. Existing `getent` and `curl` checks accept
NSS host mappings; no DNS-free flag is needed. A successful lookup proves only
name resolution, not routing, TLS, service health, or VIP ownership. Use pre-VIP
`smoke-openbao` before Keepalived activation; run `smoke-openbao-vip` only after
successful activation and the reviewed active desired-state handoff described
in [OpenBao VIP Acceptance](services/openbao/edge.md#openbao-vip-acceptance).

## Rocky Repository Policy

Repository files remain externally managed. Private inventory may enable the
`rocky_repository_policy` role with the exact effective DNF release version,
repository IDs, origins, local signing-key URLs, and signature-check settings.
HTTPS is the default and is recommended for production. Private inventory may
explicitly allow HTTP `baseurl` entries in development through
[`rocky_repository_policy_allow_http`](../roles/rocky_repository_policy/README.md).
Mirrorlists, metalinks, and signing keys remain strict.
The policy must not contain credentials. Package-consuming roles invoke this
read-only gate before DNF operations; they do not repair drift.

Validate one host without running package roles:

```bash
make check ENV=dev \
  PLAYBOOK=playbooks/maintenance/rocky-repository-policy.yml \
  LIMIT=dev-example-01
```

This check reads configured DNF repositories without refreshing metadata. It
does not prove repository reachability, package availability, immutable content,
or signing-key bytes. Keep policy disabled on a host until its exact repository
state and SSH identity have been reviewed.

## Kubernetes Bastion Inputs

Keep account declarations, public SSH keys, complete access policy, public CA
files and chart values in private configuration; keep admin kubeconfigs and SSH
private keys outside Git. The [canonical bastion guide](k8s-bastion.md#protected-inputs)
defines controller-visible paths and the account/access workflow. Native
convergence renders the CSR ConfigMap from the same policy it installs on the
host. For standalone rendering and schema details, see the
[policy CLI reference](https://codeberg.org/rch/platform-tools/src/branch/main/docs/bastion-policy.md).

## Secrets

Keep credentials outside **both** public and private Git, including encrypted
secret bundles. Use `~/.config/platform-infrastructure/` or an approved secret
manager. Private configuration references secret paths and contains only
non-secret settings and reviewed public material.

Never commit:

- raw private keys
- vault password files
- runner registration tokens
- registry passwords
- kubeconfigs for real clusters
- Kubernetes certificates or service account tokens
- OpenBao tokens
- private CA key material
- production service passwords

For strict OpenBao status checks, keep the dedicated read-only token in an
owner-private `0600` file under the outside-Git secret store. Private
inventory may reference its absolute path through `openbao_status_token_src`,
but must not contain the token value. Use
`~/.config/platform-infrastructure/config/openbao/<environment>/status.token`.
The status identity needs only `read` on `sys/storage/raft/configuration` and
`read` plus `sudo` on `sys/audit`. The default status path reads the file and
makes authenticated requests from the controller. The explicit
[SSH-local completion](../roles/openbao_status/README.md#ssh-local-bootstrap-completion)
and [active status](../roles/openbao_status/README.md#ssh-local-active-status)
paths transmit the limited token transiently to the elected active member
after health checks. Neither installs a token file there.

## Validation

From the workstation, inspect the graph and parse a selected playbook. These
commands require private inputs and do not run the plays:

```bash
make inventory ENV=dev
make syntax ENV=dev PLAYBOOK=playbooks/base-os.yml
```

Stop if any hosts, groups or paths differ from the approved environment. Follow
the [operator runbook](operator-runbook.md#dev-bring-up) for access checks,
phase ordering, service-specific checks and separate approval before writes.

For bastion validation, follow the [smoke and first-login steps](k8s-bastion.md#smoke-tests)
in the canonical guide; host smoke alone does not establish human access.
