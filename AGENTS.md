# Working in platform-config

This public repository configures existing hosts with Ansible. Start with
[the project overview](README.md) and [documentation index](docs/README.md).

## Repository Boundaries

- Keep reusable roles, playbooks, plugins, scripts, docs and safe examples here.
  Public inventories contain `.example` files only. Real inventories, host/group
  vars, policies, CA files and non-secret settings belong in `../platform-private/config/`.
- Keep **all secrets outside Git**, including private Git. Never publish keys,
  tokens, kubeconfigs, credentials, raw results or environment-specific evidence.
  Working plans, test plans and incident notes belong in `../platform-plans/config/plans/`.
- Leave templates, Proxmox, OpenTofu and VM lifecycle to their owning repos.
  `platform-tools` owns operator and CI package commands. Use the pinned
  bastion submodule; never copy runtime scripts into a role.
- Do not run live commands, deploy, publish, change private inputs or approve
  a lifecycle transition without explicit authorization. Preserve unrelated work.

## Before Editing

1. Read [development](docs/development.md), [ansible.cfg](ansible.cfg) and
   the applicable instructions below. For dependency work read
   [development requirements](requirements-dev.txt), [collections](requirements.yml)
   and [test pins](requirements-test.txt). Use [architecture](docs/architecture.md)
   to locate shared entry points.
2. Read the relevant service procedure, [role guide](docs/roles.md), defaults,
   validators, tasks, dependencies, handlers, callers and tests. Trace actual
   execution from Make, playbook or launcher. Investigate discrepancies;
   executable sources define current behavior. Preserve documented safeguards.
3. Keep changes focused. Prefer local evidence and official upstream sources.
   Use available specialist tools or agents for unclear ownership, external
   research, nontrivial verification and review after substantial edits.
   Summarize evidence relied on.

## Task-Specific Instructions

Read each applicable guide **before editing**, even when starting in shared
scripts, plugins, tests or playbooks. Follow its links to the affected contract.

| Area | Required reading |
| --- | --- |
| Inventory, controller paths, secrets | [Private workflow](docs/private-workflow.md) |
| Host preparation, packages, storage | [Host and storage rules](docs/development/host-and-registry.md) |
| Registry, host Runners | [Registry and Runner rules](docs/development/host-and-registry.md#registry) |
| Bastion | [Bastion rules](docs/development/host-and-registry.md#kubernetes-bastion), [operator guide](docs/k8s-bastion.md), [defaults](roles/k8s_bastion_access/defaults/main.yml), [vendor](vendor/README.md) |
| Certificates and trust | [Security](docs/security/README.md), [exchange](docs/pki-exchange-setup.md), [role](roles/pki_host_local_certificate/README.md) |
| RKE2, add-ons, cluster Runners | [RKE2 rules](docs/development/rke2.md), [operations](docs/rke2-operations.md) |
| Kyverno role or launcher | [Controller and CI contracts](roles/rke2_kyverno/README.md) |
| OpenBao, edge, failover | [OpenBao rules](docs/development/openbao.md), [operation phases](docs/operations/README.md#openbao) |
| Monitoring, etcd, Alloy | [Monitoring rules](docs/development/monitoring.md), [supported paths](docs/services/monitoring/README.md) |
| Fixed operations and summaries | [Catalog](docs/operations/README.md), [launcher](scripts/platform-config-operation) and every affected service guide |

## Operational Safeguards

- Dev `site.yml` can mutate hosts before a later guard fails. Combined
  monitoring is blocked. `playbooks/openbao.yml` is pristine inactive staging
  only. Never use ordinary convergence to migrate, recover or activate services.
- Preserve host scope, inventory precedence, strict types, all-host barriers,
  SSH identity, strict TLS and reviewed source pins. Keep task-only checks
  independent of role dependencies. Do not infer safety from `--check`.
- Keep fixed routes, transport snapshots, per-host phase evidence, approvals,
  writer exclusion, zero-change gates and recovery contracts. Keep secrets
  and raw diagnostics out of diffs, callbacks, fixtures and reports.
- Keep target-local keys on the target. For GitLab use only `platform-pki
  gitlab-package`; filesystem exchange exposes only signed request and response
  payloads via pre-provisioned access. No controller transport, SSH provisioning
  or caller-selected coordinates. Preserve receipt- and journal-bound bytes.
- Stop on uncertain state. Never erase retained evidence, retry one-shot
  actions, bypass admission or infer live qualification from offline tests.

## Verification

Use the Podman wrapper for Ansible, Python tests and lint. Never install project
Python dependencies on the host. Build or refresh with `make deps`.
For focused tests use exact files or node IDs, no trailing `.`, with the
timeout inside the wrapper:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 240s \
  python -m pytest -n 0 -x --durations=10 tests/python/test_harness.py
```

Batch input matrices through the real validator. Reserve full lifecycle and
transport runs for their specific contracts. See [focused suites](docs/development/focused-tests.md)
and [testing](docs/testing.md). Use `make check-docs`, `make yamllint`, `make lint`
and `make test` as appropriate. Serial `make verify` is authoritative;
parallel checks are supplemental. Private checks require approved inputs.

## Documentation and Completion

Update the guide that owns changed behavior and any affected skill docs.
Update README for scope, onboarding or navigation and AGENTS for shared rules
or routing. Keep details in linked guides. Check the diff, report commands,
results, skipped checks and remaining risks. Never revert unrelated changes.
