<div align="center">
  <img src="assets/brand/platform-config-forge-avatar-transparent-512.png" width="160" alt="">
</div>

# Platform Config

Ansible playbooks and roles for configuring existing Linux hosts, storage,
Kubernetes clusters and platform services. Engineers use this repository to
review proposed changes, apply approved configurations and check the result.
The public checkout includes examples and tests you can use without access to
a running environment.

[Documentation](docs/README.md) · [News](NEWS.md) · [Changelog](CHANGELOG.md)

## Scope

VM provisioning happens before Ansible runs. [Architecture](docs/architecture.md)
shows how the controller, inventory, playbooks and roles fit together.

| Input | Where it belongs |
| --- | --- |
| Public code, documentation and `.example` inventories | This repository |
| Real inventory, variables, policies and public CA files | `../platform-private/config/` |
| Passwords, private keys, tokens and kubeconfigs | Outside Git, including private Git |
| Working plans and environment-specific notes | `../platform-plans/config/plans/` |

## Requirements

Install Git, Bash, Make and Podman on the workstation. The container supplies
Ansible, collections, Python dependencies and linters. The initial build and
submodule checkout need access to their sources. For bastion work, use the
[pinned runtime](vendor/README.md).

## Quick Start

From the repository root, initialize the checkout and run local checks:

```sh
git submodule update --init --recursive
make deps
make help
make check-docs
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  ansible-playbook -i inventories/dev/hosts.yml.example playbooks/base-os.yml --syntax-check
```

Expect the documentation check to pass and Ansible to print the playbook
name. The syntax check parses a public example without connecting to hosts.
See [Getting Started](docs/getting-started.md) and [Troubleshooting](docs/troubleshooting.md).

## Verification

| Command | Purpose |
| --- | --- |
| `make check-docs` | Check local links, catalogs, commands and examples. |
| `make yamllint` and `make lint` | Lint YAML and Ansible. |
| `make test` | Run the complete serial pytest suite. |
| `make verify` | Authoritative serial merge checks. |

These checks use the isolated test profile. `make shell` opens the operational
profile, which can access private inputs. See [testing](docs/testing.md) for
focused, parallel and opt-in integration checks.

## Operational Entry Points

**Do not run the dev site as a first step.** Generic Make checks and applies
default to `playbooks/site.yml`. Earlier plays can change hosts before blocked
monitoring or pristine-only OpenBao staging stops the run. Never apply
`playbooks/openbao.yml` to an initialized or active cluster.

For real environments, start with the [operator runbook](docs/operator-runbook.md),
[private configuration](docs/private-workflow.md) and
[managed-host prerequisites](docs/development.md#managed-host-requirements).
Confirm the environment, selected hosts, lifecycle phase and approvals in the
[operation catalog](docs/operations/README.md). Some smoke tests write data.

| Task | Guide |
| --- | --- |
| Prepare access, storage and trust | [Host bootstrap](docs/ansible-host-bootstrap.md) · [Storage](docs/storage-check.md) · [Security](docs/security/README.md) |
| Deploy GitLab or a Runner | [GitLab CE](docs/operator-runbook.md#homelab-bring-up) · [Runners](docs/operator-runbook.md#gitlab-runners) |
| <a id="registry"></a>Set up a Zot OCI registry | [Registry operations](docs/registry-operations.md) |
| <a id="rke2"></a>Provision an RKE2 cluster or change add-ons | [RKE2 operations](docs/rke2-operations.md) |
| Configure bastion access | [Bastion](docs/k8s-bastion.md) · [Security baseline](docs/k8s-bastion-security-baseline.md) |
| <a id="openbao"></a>Stage, bootstrap or operate OpenBao | [OpenBao lifecycle](docs/operations/README.md#openbao) |
| <a id="monitoring"></a>Check monitoring support | [Monitoring status and paths](docs/services/monitoring/README.md) |

For [Podman 6.1.4](docs/monitoring-etcd-host-preparation.md#podman-6-single-image-store)
apply verifies the etcd image in the dedicated XFS store.

## Repository Family

| Repository | Responsibility |
| --- | --- |
| [platform-template-builder](https://codeberg.org/rch/platform-template-builder) | Proxmox VM templates |
| [platform-infra](https://codeberg.org/rch/platform-infra) | OpenTofu provisioning |
| [platform-k8s-bastion](https://codeberg.org/rch/platform-k8s-bastion) | Bastion runtime and operator tools |
| [platform-tools](https://codeberg.org/rch/platform-tools) | Operator and CI commands, including PKI exchange |
| `platform-ci` | Shared CI components |
| `platform-private` and `platform-plans` | Environment configuration and working plans |
| [platform-docs](https://codeberg.org/rch/platform-docs) | Cross-repository architecture and operations |

## Documentation

Use the [role catalog](docs/roles.md) or [glossary](docs/glossary.md) for
reference. Read the [development guide](docs/development.md) before
contributing. Automated contributors should also read [AGENTS.md](AGENTS.md).

## License

[MIT License](LICENSE)
