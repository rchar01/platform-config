# Getting Started

Use a public checkout to inspect an example inventory, parse a playbook and
run a small test. None of these steps contacts managed hosts or needs private
configuration. The initial build and submodule checkout use network access.

## Prepare the Workstation

Install Git, Make and Podman. Start in the `platform-config` repository root
on a workstation where you can run containers as your own user.

```bash
git submodule update --init --recursive
make help
make deps
make check-dev-toolchain
```

`make help` lists supported commands. `make deps` builds the development
image; the last command prints the installed versions and checks Python
dependencies. Rebuild whenever the container inputs change. The
[bastion submodule](../vendor/README.md) supplies runtime files for bastion
work. Do not install project Python packages on the workstation.

## Inspect an Example Inventory

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  ansible-inventory -i inventories/dev/hosts.yml.example --graph
```

Look for `@rocky` and groups such as `@rke2_servers`. The
[example](../inventories/dev/hosts.yml.example) illustrates group membership.
Ansible accepts `.example` as YAML through [ansible.cfg](../ansible.cfg).
Example variable files illustrate inputs; they do not supply a working site.

## Parse a Playbook

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  ansible-playbook -i inventories/dev/hosts.yml.example playbooks/base-os.yml --syntax-check
```

Expect `playbook: playbooks/base-os.yml`. Open the [playbook](../playbooks/base-os.yml):
its `hosts: rocky` matches the group above. Follow `common` to the
[role guide](../roles/common/README.md) and [tasks](../roles/common/tasks/main.yml).
Syntax checking does not prove that private inputs or target prerequisites
are valid. `--check` can contact hosts; keep this exercise on `--syntax-check`.

## Run a Small Test

```bash
make check-docs
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 240s \
  python -m pytest -n 0 -x --durations=10 tests/python/test_harness.py
```

Expect success and a pytest summary with no failures. The harness tests use
local subprocesses. For the entire merge check run `make verify`. See
[troubleshooting](troubleshooting.md) if a command fails.

## Choose Your Next Step

- **Contributing:** read [architecture](architecture.md), then [development](development.md).
- **Operating a system:** arrange authorized [private inputs](private-workflow.md),
  authenticate SSH host keys and use the [operator runbook](operator-runbook.md).
  `make shell` and ordinary container invocations can mount real credentials.
  Never try `make apply` as a setup test.
