# Testing Guide

Start with [setup](getting-started.md). Run commands on the workstation in
the repository root. No private inventory is required for the default suite.

## Running Tests

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 240s \
  python -m pytest -n 0 -x --durations=10 tests/python/test_harness.py
```

Replace the last argument with exact test files or `file.py::test_name`.
Use `-x` for the first failure and durations for slow tests. Never append
`.` to a focused selection: that also collects the repository. Put `timeout`
**inside** the wrapper so it bounds the container command.

| Goal | Command or guide |
| --- | --- |
| Check the actual toolchain and dependencies | `make check-dev-toolchain` |
| Verify mounts, identity and cleanup | `make check-test-container-profile` and `make check-container-wrapper` |
| Verify links, examples and catalogs | `make check-docs` |
| Check YAML and Ansible | `make yamllint` and `make lint` |
| Run all Python tests serially | `make test` |
| Get supplemental parallel feedback | `make test-parallel TEST_WORKERS=2` or `make verify-parallel` |
| Run the authoritative serial merge check | `make verify` |
| Select relevant service coverage | [Focused examples](development/focused-tests.md) |
| Exercise native images and services | [Opt-in integration tests](development/integration-tests.md) |

`make verify` checks the toolchain, container profile, wrapper, documentation,
YAML and Ansible lint, then runs the full serial suite. The parallel variant
runs non-serial tests with two workers by default, then the `serial` tests
without workers. Both leave integration targets out.

## This Repository

### Test Layout And Commands

- Python tests are collected from `tests/python/test_*.py`.
- Shared fixtures and the subprocess harness are in
  `tests/python/conftest.py`.
- Ansible invocation helpers are in `tests/python/ansible_test_helpers.py`.
- Synthetic Ansible fixtures are under `tests/fixtures/`.
- Opt-in Podman and system integration tests are under `tests/integration/`.

PKI helper tests need root in the test namespace or working `unshare -Ur`.
Some [Alloy tests](development/integration-tests.md#alloy) skip without the
generated `platform-pki` zipapp. Review skip reasons before claiming coverage.

<a id="testing-model"></a>
<a id="choosing-python-or-bash"></a>
<a id="python-test-implementation"></a>
<a id="bash-integration-test-implementation"></a>

### Writing Tests

Choose a [test layer](development/test-design.md#testing-model) and
[language](development/test-design.md#choosing-python-or-bash). Follow the
[Python fixture and subprocess rules](development/test-design.md#python-test-implementation)
or [Bash integration pattern](development/test-design.md#bash-integration-test-implementation).

<a id="build-the-toolchain-image"></a>
<a id="use-separate-development-and-test-profiles"></a>
<a id="rebuild-deliberately"></a>

## Development Containers

All default test and lint targets use `scripts/in-container` with the sanitized
`test` profile. The source tree is mounted read-only at `/workspace`, while an
invocation-local directory is mounted read-write at `/workspace/.ansible`.
Private configuration, SSH material, the external secret store, the SSH agent,
and Podman sockets are not exposed.

Follow [workstation setup](getting-started.md#prepare-the-workstation).
Run `make deps` after changing `Containerfile.dev`,
`requirements-dev.txt`, `requirements-test.txt`, or `requirements.yml`. The
wrapper builds a missing image but does not detect that an existing image is
stale.

## Version Pinning Strategy

Use the [container build](../Containerfile.dev), [development ranges](../requirements-dev.txt),
[test pins](../requirements-test.txt), [Galaxy collections](../requirements.yml)
and [pytest configuration](../pyproject.toml) as the sources of truth.

### Current Version Constraints

The manifests above define exact test and collection versions, a digest-pinned
base image and compatible ranges for development tools. Compare effective
versions with `make check-dev-toolchain` after a rebuild.

Debian packages installed by `apt-get` are not individually version-pinned or
resolved through a snapshot repository. The base-image digest therefore fixes
the starting image but does not guarantee identical package resolution on every
future rebuild. Several disposable Rocky integration fixtures use the mutable
`10.1` tag. Selected service-image qualification tests instead use immutable
image digests and separately assert properties such as application version,
architecture, and runtime identity.
