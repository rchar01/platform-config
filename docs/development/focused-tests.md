# Focused Offline Tests

Run individual commands on the workstation after [setup](../getting-started.md).
Use the isolated profile and exact file or node IDs. The examples below use
synthetic inputs. [Native integration tests](integration-tests.md) and live
acceptance have separate requirements.

- [Documentation and inventory](#documentation-and-inventory) · [OpenBao](#openbao) · [Storage](#storage) · [RKE2](#rke2) · [Monitoring](#monitoring)

## Documentation and Inventory

```bash
make check-docs
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 120s \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_check_docs.py tests/python/test_inventory_helpers.py
```

The first command checks the current checkout. The tests exercise the checker
in temporary Git repositories and use fake Ansible commands to verify which
inventory the helpers select. They never source private environment files.

## OpenBao

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_openbao_bootstrap.py tests/python/test_openbao_pki_ci_entry_points.py
```

The OpenBao PKI tests cover per-node request and response entry points. Their
`LIMIT` must literally name one canonical OpenBao host and no unrelated host.
That differs from `playbooks/openbao.yml` staging and the bootstrap maintenance
playbooks, which require the complete OpenBao cluster. The PKI activation source
contract also requires inactive masked staging, temporary unmasking only around
the fixed role route, and unconditional stop/remask restoration.

### VIP and Keepalived

Focused offline OpenBao Keepalived activation and VIP smoke checks use the
sanitized test profile, without private configuration, secrets, or managed hosts:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -x --durations=10 \
  tests/python/test_openbao_keepalived_activation.py \
  tests/python/test_openbao_vip_smoke.py \
  tests/python/test_keepalived_vip_render.py
```

These tests check orchestration, rendering and rollback with synthetic
observations. See [edge activation](../services/openbao/edge.md) for target
network, SELinux, probe and handoff requirements.

Focused Keepalived script SELinux regression checks:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 90s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_keepalived_vip_script_selinux.py
```

These execute the production native policy probe with API-shaped read-only
doubles, including positive `getfilecon` lengths, five-argument access-vector
decisions, denied execute/transition/entrypoint/execute_no_trans bits including
permissive mode, same-domain dependencies, and full-context drift. Staging
requests policy defaults only for the script and its directory. Offline tests,
native policy queries, and UID-only readiness do not prove execution in the real
Keepalived service-script context. That read-only target probe remains separate,
after reviewed stopped-artifact repair; activation does not repair SELinux state.

### HAProxy

The separate [OpenBao failover suites](../openbao-failover.md#offline-verification)
exercise one-shot intent, restoration, expired-plan recovery, exact CI identity,
and complete sanitized reporting with synthetic service/network observations.

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 90s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_openbao_haproxy_activation_enable.py
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 90s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_openbao_haproxy_activation_preflight.py
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 90s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_openbao_haproxy_ca_guard.py
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 90s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_openbao_haproxy_ca_staging.py
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 90s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_openbao_haproxy_rollback.py
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 90s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_openbao_haproxy_caller_source.py
```

The activation-entry test resolves the real role with external collections
hidden, shadowing only target I/O and service management. Native SELinux probes
use read-only binding doubles to check exact labels and reject missing/wrong
records before startup. These are not live SELinux or endpoint qualification.
CA tests also exercise byte-identical copy staging, native certificate validation,
check mode, and prospective service-domain policy decisions, including denied
access in permissive mode. Rollback tests cover conditional failed-state reset,
clean shutdown without a latch, incomplete results, bounded path retries,
complete multi-host reports, and retained consumed records. Binding and service
doubles do not prove live SELinux execution or host recovery.

Caller-source tests execute the target parser and cover excluded/missing peers,
stable source-port-independent plan evidence, and drift before enablement. The
native `tests/python/test_openbao_haproxy_client_acl.py` regression renders the
production template and tests strict TLS through actual HAProxy: adding only the
caller's synthetic `/32` permits HTTP 200 while another source stays blocked.
Run it inside a container with `haproxy`, `curl`, and `openssl` available:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  python -m pytest -n 0 -x --durations=10 tests/python/test_openbao_haproxy_client_acl.py
```

It skips explicitly if those native tools are absent; a skip is not ACL
verification. Neither synthetic loopback tests nor SSH-peer observations prove
the source address seen from a real CI job after network address translation.

### Default Suite Coverage

`make verify` also exercises synthetic strict OpenBao health and Raft status
predicates. The fixtures require one active node, two standbys, three voters,
one matching leader, and stable repeated observations while rejecting sealed,
split-cluster, non-voter, leader-mismatch, and changing-index states. These
fixtures do not replace live initialized-cluster qualification.

The authoritative pytest suite also exercises the OpenBao-hosted observer
playbooks with mocked roles. It verifies exact three-host selection, rejection
of partial and unrelated limits, disabled staging, explicit activation, derived
timer/service state, role composition order, smoke activation gates, and public
inventory defaults. These tests do not contact managed hosts. The opt-in
`make test-platform-external-probe-alloy` lane remains the runtime-backed role
test; neither lane proves production monitoring VIP, PKI, remote-write ingestion,
PostgreSQL, or Garage behavior.

The default suite also checks the maintenance-only OpenBao rolling contract:
explicit confirmation, full-cluster selection, standby-first inventory order,
`serial: 1`, leadership-drift aborts, conditional manual-unseal pauses, and
strict voter recovery before advancing. The disposable Rocky test separately
proves that unchanged active convergence reports no restart requirement.

The OpenBao staging scenario uses shadow roles to prove exact firewalld, Podman,
OpenBao, HAProxy, and Keepalived order. It rejects malformed or partially selected
clusters, an unready ownership contract, invalid component configuration, and
any requested service activation before a role can mutate a host. It does not
exercise real packages or services.

## Storage

Focused synthetic storage acceptance checks run inside the development
container and do not contact hosts or mutate disks:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -x --durations=10 tests/python/test_storage_volume_test_acceptance.py
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container ansible-playbook -i inventories/config-test/hosts.yml.example playbooks/maintenance/storage-volume-test.yml --syntax-check
```

These checks cover the isolated inventory, helper rejection paths, approvals,
playbook contracts, and Make guards. They are not live evidence for partition,
LVM, XFS, mount, idempotency, or reboot behavior; that evidence requires the
explicit `storage-test-*` sequence against a disposable fixture described in
[Storage Volume Acceptance Fixture](../storage-volume-test.md).

For the shared launcher and existing storage contracts:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -x --durations=10 \
  tests/python/test_storage_check.py tests/python/test_storage_apply.py \
  tests/python/test_operation_summary.py
```

These cover single-node scope, fixed check/apply commands, phase-failure gates,
signal handling, transport-only controller JSON and snapshot isolation, pre-ping
mounted-state validation, and real Ansible callback rejection of a changed second apply.
Mounted-state assertions use synthetic target probes; they do not qualify live
LVM/XFS, kernel mount behavior, or private excluded-path requirements. See
[Storage Apply](../storage-check.md#storage-apply).

## RKE2

The [Calico MTU canary checks](../rke2-calico-mtu-canary.md#bounds-and-verification)
exercise native transaction logic, artifact custody, real Ansible entry points
and fixed launcher evidence offline. The separate `platform-ci` actual-owner
fixture joins rendered CI shell to these entry points without managed-host access.

For aliases-only preparation, run these focused offline checks:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_host_aliases.py \
  tests/python/test_rke2_host_aliases_operations.py \
  tests/python/test_common_host_aliases.py
```

These exercise the shared common-task extraction, strict node guard, and real
nine-host Ansible runs with only fixed target paths relocated into disposable
fixtures. They cover missing-block check-mode prediction without file writes,
unmanaged-byte preservation, idempotence, late-node failure barriers, existing
cloud-template guards, and post-apply NSS failure with retained aliases. Native
launcher/callback checks complement synthetic transport-schema, scope, phase
failure, and interruption cases. No test writes real `/etc/hosts` or contacts
managed nodes. See [RKE2 Host Aliases](../rke2-host-aliases.md) for the live contract;
offline evidence does not qualify private host resolution or authorize apply.

## Monitoring

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_etcd_bootstrap.py tests/python/test_monitoring_etcd_activation.py
```

The stopped-only PostgreSQL role has a separate focused suite:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 240s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_postgres.py
```

See the [monitoring overview](../services/monitoring/README.md) for each
target-local phase's own test selection and current limitations.
