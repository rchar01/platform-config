# Development

Use the Podman development container for Ansible and lint tooling. This keeps
Python packages, Ansible collections, and linters out of the host environment.
See the [Testing Guide](testing.md) for the reusable Python and Bash test model,
container isolation design, execution lanes, and dependency-pinning details.

The [Calico MTU canary checks](rke2-calico-mtu-canary.md#bounds-and-verification)
exercise native transaction logic, artifact custody, real Ansible entry points
and fixed launcher evidence offline. The separate `platform-ci` actual-owner
fixture joins rendered CI shell to these entry points without managed-host access.

```bash
make deps
make shell
```

The repository Makefile wraps the container and common Ansible operations:

```bash
make help
make syntax ENV=dev
make verify
```

Required local tools:

- Podman on the workstation or CI runner
- Git and Make
- Ansible from `requirements-dev.txt`, installed inside `Containerfile.dev`
- pytest and direct test dependencies from `requirements-test.txt`, installed inside `Containerfile.dev`
- Ansible Galaxy collections from `requirements.yml`, installed inside `Containerfile.dev`
- Git when using `vendor/platform-k8s-bastion` as a submodule

Useful checks:

```bash
make inventory ENV=dev
make syntax ENV=dev
make syntax ENV=dev PLAYBOOK=playbooks/k8s-bastion-access.yml
make lint
make yamllint
make check-dev-toolchain
make check-test-container-profile
make check-container-wrapper
make test
make test-parallel
make verify-parallel
make test-keepalived-vip-rocky
make test-keepalived-vip-behavior
make test-podman-host-rocky
make test-gitlab-runner-podman-rocky
make test-platform-external-probe-alloy
make test-openbao-haproxy-rocky
make test-monitoring-haproxy-capabilities
make test-monitoring-artifact-identities
make test-monitoring-etcd-image
make test-monitoring-etcd-cluster
make test-monitoring-etcd-rocky
./scripts/in-container pytest -q tests/python/test_monitoring_etcd_bootstrap.py
./scripts/in-container pytest -q tests/python/test_monitoring_etcd_activation.py
make test-monitoring-garage-cluster
make test-monitoring-garage-loki
make test-monitoring-garage-loki-cluster
make test-monitoring-garage-mimir
make test-monitoring-grafana-postgresql
make test-openbao-image
make test-openbao-rocky
./scripts/in-container pytest -q tests/python/test_openbao_bootstrap.py
./scripts/in-container pytest -q tests/python/test_openbao_pki_ci_entry_points.py
./scripts/in-container ansible-playbook -i inventories/dev/hosts.yml.example playbooks/openbao-pki-request.yml --syntax-check
./scripts/in-container ansible-playbook -i inventories/dev/hosts.yml.example playbooks/openbao-pki-activate.yml --syntax-check
```

The OpenBao PKI tests cover per-node request and response entry points. Their
`LIMIT` must literally name one canonical OpenBao host and no unrelated host.
That differs from `playbooks/openbao.yml` staging and the bootstrap maintenance
playbooks, which require the complete OpenBao cluster. The PKI activation source
contract also requires inactive masked staging, temporary unmasking only around
the fixed role route, and unconditional stop/remask restoration.

Focused offline OpenBao Keepalived activation and VIP smoke checks use the
sanitized test profile, without private configuration, secrets, or managed hosts:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
  tests/python/test_openbao_keepalived_activation.py \
  tests/python/test_openbao_vip_smoke.py \
  tests/python/test_keepalived_vip_render.py
```

These checks cover the approval-bound activation and rollback orchestration,
Keepalived rendering and preflight contracts, and the separate VIP smoke path.
`smoke-openbao` remains strict direct-node plus all-three-HAProxy smoke only for
the pre-VIP phase. `smoke-openbao-vip` imports it and adds active desired
Keepalived validation, actual active/enabled service state on all three hosts,
repeated exact single-owner checks on the configured interface, strict forced-VIP
service-hostname TLS and ordinary service-name resolution (DNS or static host
mapping), and matching cluster identity. Run live VIP smoke only after successful
activation and the reviewed active desired-state handoff. See
[OpenBao Without DNS](private-workflow.md#openbao-without-dns) for the separate
controller, Docker job, and managed-host mappings; controller file overrides
must be exported before wrapper launch.
Controlled fixtures do not establish live VRRP, target firewall or anti-spoofing
readiness, duplicate-address detection, live name resolution/TLS, failover, or recovery.

Focused Keepalived script SELinux regression checks:

```bash
timeout 90s env PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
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

Focused HAProxy activation checks (each bounded independently):

The separate [OpenBao failover suites](openbao-failover.md#offline-verification)
exercise one-shot intent, restoration, expired-plan recovery, exact CI identity,
and complete sanitized reporting with synthetic service/network observations.

```bash
timeout 90s env PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
  tests/python/test_openbao_haproxy_activation_enable.py
timeout 90s env PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
  tests/python/test_openbao_haproxy_activation_preflight.py
timeout 90s env PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
  tests/python/test_openbao_haproxy_ca_guard.py
timeout 90s env PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
  tests/python/test_openbao_haproxy_ca_staging.py
timeout 90s env PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
  tests/python/test_openbao_haproxy_rollback.py
timeout 90s env PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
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
python -m pytest -n 0 -s -q tests/python/test_openbao_haproxy_client_acl.py
```

It skips explicitly if those native tools are absent; a skip is not ACL
verification. Neither synthetic loopback tests nor SSH-peer observations prove
the source address seen from a real CI job after network address translation.

Standalone dev acceptance does not depend on monitoring; production monitoring
is still required. Offline checks do not authorize activation or normal
onboarding. Each live activation needs separate approval and acceptance-only
traffic until named administrator access, local audit rotation, and recovery
gates pass. After success, private Keepalived desired state must be
enabled/started and `openbao_keepalived_activation_ready` reset to false. Never
use ordinary `playbooks/openbao.yml` staging on an active or initialized cluster.
See [OpenBao VIP Acceptance](operator-runbook.md#openbao-vip-acceptance).

OpenBao edge orchestration is shared by the operator and GitLab lanes.
`plugins/action/openbao_activation_plan.py` delegates schema `1`, 1800-second
TTL, exclusive plan publication, and clean committed source/private inventory
identity checks to `plugins/module_utils/platform_openbao_activation_plan.py`.
Plans bind environment, exact hosts, evidence, and lane; CI additionally binds
image/project/pipeline/plan-job identity. Read-only plan mode may inspect
readiness false, but activation requires exactly boolean true on every host.
Commit the approved readiness declaration before planning: a later private
readiness commit invalidates the plan's inventory SHA.

`platform-tools` owns the six-command `platform-openbao-edge` facade; this repo
owns only its fixed `openbao-*` routes in `scripts/platform-config-operation`
and Ansible orchestration. The four plan/activation routes require `--plan`.
Exact TTY approval belongs to the operator lane; the matching same-pipeline
protected manual job authorizes CI without a TTY. Existing direct interactive
Make activation targets remain available. Operator plans stay outside every Git
repository in an existing current-owner `0700` non-symlink directory, with a new
`0600` file and no overwrite; CI uses only its fixed restricted artifact.

`roles/openbao/files/platform-openbao-edge-guard` is the target-root exclusion
and consumption boundary, not a controller lock. It writes `active/owner.json`
and permanent `consumed/<plan_id>` records under the fixed
`/var/lib/platform-config/openbao-edge-guard` root before final preflight.
Only supported HAProxy/Keepalived activations participate; prohibit concurrent
other lifecycle work. Partial acquisition, interruption, unknown rollback, and
unverified release retain affected records for reviewed recovery. There is no
automatic unlock or consumed-record deletion. Qualification or per-host verified
rollback permits owned guard release, never plan reuse.

Keep CI planning, manual start, qualification, rollback, and reporting in CI.
Reports must present lifecycle handoff keys without exposing plan evidence.
Neither lane edits or pushes private desired state: the active service contract
and reset readiness gate require reviewed private commits. The reviewed firewall
lifecycle/policy must match private commits and plan evidence; neither edge route
automatically changes the firewall service lifecycle. Enabling enforcement, when
chosen, needs separate approval rather than being a universal prerequisite.
These are implementation contracts, not proof of live acceptance; see
[OpenBao Edge Plans](operator-runbook.md#openbao-edge-plans)
for the operational sequence and recovery boundary.

For enabled HAProxy/Keepalived roles with `*_firewalld_manage: true`, the firewall
contract requires explicit `firewalld_service_enabled: false` with
`firewalld_service_state: stopped`, or `true` with `started`. Mixed pairs, string
booleans, and missing lifecycle declarations must fail closed; the legacy
`firewalld_enabled` shorthand is not a mode selector. Disabled mode requires
actual inactive/boot-disabled firewalld and offline permanent configuration/rule
validation, skipping only daemon-running and runtime-rule-enforcement checks.
Active mode requires actual active/boot-enabled firewalld and correct runtime
and permanent rules. Do not disable rule management or add bypass flags.
Firewalld off means no host-firewall enforcement from firewalld and no operative
firewalld allowlists, not equivalent security or production qualification.
Cluster/quorum, approval, guard, VIP ownership, network, peer VRRP, anti-spoofing,
and DAD gates are unchanged. See the
[firewall contract](firewalld.md#haproxy-and-keepalived-lifecycle); documenting it
does not establish test coverage or live acceptance.

Focused synthetic storage acceptance checks run inside the development
container and do not contact hosts or mutate disks:

```bash
./scripts/in-container python -m pytest -q tests/python/test_storage_volume_test_acceptance.py
./scripts/in-container ansible-playbook -i inventories/config-test/hosts.yml.example playbooks/maintenance/storage-volume-test.yml --syntax-check
```

These checks cover the isolated inventory, helper rejection paths, approvals,
playbook contracts, and Make guards. They are not live evidence for partition,
LVM, XFS, mount, idempotency, or reboot behavior; that evidence requires the
explicit `storage-test-*` sequence against a disposable fixture described in
[Storage Volume Acceptance Fixture](storage-volume-test.md).

For aliases-only preparation, run these focused offline checks:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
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
managed nodes. See [RKE2 Host Aliases](rke2-host-aliases.md) for the live contract;
offline evidence does not qualify private host resolution or authorize apply.

For the shared launcher and existing storage contracts:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container python -m pytest -n 0 -q \
  tests/python/test_storage_check.py tests/python/test_storage_apply.py \
  tests/python/test_operation_summary.py
```

These cover single-node scope, fixed check/apply commands, phase-failure gates,
signal handling, transport-only controller JSON and snapshot isolation, pre-ping
mounted-state validation, and real Ansible callback rejection of a changed second apply.
Mounted-state assertions use synthetic target probes; they do not qualify live
LVM/XFS, kernel mount behavior, or private excluded-path requirements. See
[Storage Apply](storage-check.md#storage-apply).

`ansible-lint`, `yamllint`, and `make test` are development checks. They are not required on managed hosts. These Make targets use the development image through a sanitized test profile: the public repository is mounted read-only at `/workspace`, invocation-local writable state is overlaid at `/workspace/.ansible`, and private configuration, SSH files, the external secret store, the SSH agent, and the Podman socket are not exposed. Their configuration excludes `.ansible/` and the vendored bastion runtime.

`make check-dev-toolchain` reports the Python, pytest, Ansible, lint, shell, crypto, and GNU utility versions used by tests and runs `python -m pip check`. `make check-test-container-profile` verifies the sanitized mount, identity, cache, executable-scratch, and secret-isolation contract. `make check-container-wrapper` verifies success, failure, SIGINT/SIGTERM interruption status, and temporary-state cleanup. All three checks are included in `make verify`.

`make test` runs the complete authoritative pytest suite serially. PKI helper
tests feature-probe `unshare -Ur` and fail when effective namespace root is
unavailable instead of silently skipping required coverage. `make test-parallel`
runs tests not marked `serial` with `TEST_WORKERS=2` by default, then runs the
timing-sensitive child-process tests serially. The two selections are disjoint
and together cover the same collected tests as `make test`. For faster local
feedback, `make verify-parallel` runs the same toolchain, container-boundary,
wrapper, lint, and YAML checks as `make verify`, but uses `make test-parallel`.
It is supplemental; run serial `make verify` as the authoritative merge check.

Run `make deps` after changing `Containerfile.dev`, `requirements-dev.txt`, `requirements-test.txt`, or `requirements.yml`. The generic container wrapper builds only when the local image is absent; it does not detect a stale existing image.

`make test-keepalived-vip-rocky` is an opt-in integration check outside
`make verify`. It downloads packages, starts a rootless disposable Rocky 10.1
systemd container with `NET_ADMIN` for a dummy interface, keeps Keepalived stopped,
and verifies role convergence, candidate rejection, and stale peer-rule removal.

`make test-keepalived-vip-behavior` builds a cacheable Rocky 10.1 fixture image
with exact Keepalived `2.2.8-9.el10`, then converges three systemd containers on
an invocation-local internal Podman network. It verifies one preferred VIP owner,
process-loss failover, a repeated preferred-node loss, the 60-second failback
delay, tracked-service hard faults through all three priorities, no owner when all
nodes are faulted, recovery, and node-local ownership metrics from the same live
topology. The lane uses only its dynamically allocated fixture subnet and removes
its labeled containers and network; it does not exercise target networking,
partitions, firewalld, production timing, or deployed observers.

`make test-podman-host-rocky` is also opt-in. It installs the exact approved
Podman package in a privileged disposable Rocky 10.1 systemd container, verifies
the OverlayFS exception against an external deny policy without altering that
policy, verifies check-mode non-mutation and fail-closed disabled-mode handling,
keeps the API socket disabled, exercises native Quadlet generation without
starting the generated service, and requires enabled-mode idempotency. The
container shares its host kernel, so successful disabled-mode module loading and
unit removal remain a managed-host check rather than a disposable-container test.

`make test-gitlab-runner-podman-rocky` is an opt-in manager-socket integration
check. It starts a privileged disposable Rocky 10.1 systemd target, pre-seeds a
fake local Runner registration, enables the rootful Podman socket, and starts a
digest-pinned Runner manager image. It verifies the exact manager-only socket mount,
Quadlet SELinux label exception, check-mode non-mutation, opt-out removal, and
idempotency without contacting a real GitLab instance or running a real CI job.

`make test-openbao-image` is also opt-in. Preload the development image and the
exact OpenBao `2.6.1` `linux/amd64` reference before running it; the test fails on
missing images and never pulls or builds implicitly. An explicit preload is:

```bash
podman pull ghcr.io/openbao/openbao@sha256:15e90b578c970ae57b596ed51295380cd54f93860fe36758f05b455d71aae0e0
PLATFORM_CONFIG_DEV_IMAGE=localhost/platform-config-dev:latest make test-openbao-image
```

It verifies artifact identity and valid/invalid native HCL, then uses synthetic
P-384 TLS material in a non-root disposable instance. Only the synthetic config
is bind-mounted; the private Raft directory is created by UID `100` on a bounded
container tmpfs. The endpoint is published on an ephemeral loopback port, with
no retry joins, initialization, unseal or real service/storage access. Checks cover
strict CA/hostname and served-leaf identity, typed uninitialized health, wrong
CA/name/key rejection, actual disposable Raft writes, clean shutdown and unchanged
certificate bytes/synthetic unmounted data. Test keys and fixtures are Git-ignored
and removed on successful cleanup.

A separate detached instance exercises Podman's target-side runtime cap after
the launcher exits. Normal shutdown must exit zero; the hard-cap scenario must
exit nonzero without OOM in its bounded interval. Do not require one portable
timeout exit code or count timeout as successful TLS validation. Cleanup tracks
owned container IDs, preserves failures and reports retained protected fixtures
if cleanup fails. This proves neither actual SSH-loss recovery nor the real unit's
state, and host Podman results do not automatically qualify target Podman 5.4.

`make test-openbao-rocky` installs Podman in a privileged disposable Rocky 10.1
systemd container, stages the role with its service disabled, verifies check
mode, idempotency, mount rejection, and atomic candidate preservation, then
explicitly starts an uninitialized node, requires TLS health status `501`, and
returns it to an idempotent disabled state without initialization or unseal.
Uninitialized health is not evidence of an empty Raft directory after startup.
The deactivation path also removes seeded persistent systemd enablement and
proves a failed pre-Quadlet staging attempt remains masked across daemon reload.

`make test-platform-external-probe-alloy` downloads the official Alloy `1.18.1`
AMD64 RPM and converges both staged roles in a disposable Rocky systemd
container. It verifies SHA-256 and exact package identity, disabled service/timer
lifecycle, native complete-config validation and candidate preservation,
idempotency, exact kernel VIP ownership metrics, and runtime blackbox results
against controlled strict TLS, redirect, status, body, and client-certificate
fixtures. The checksum-verified RPM is reused from the ignored `.artifacts/`
cache; an invocation lock prevents concurrent tests from publishing a partial
download, and a missing or invalid cache entry is downloaded again.
The controlled HTTPS fixture also proves the locked Grafana `13.1.3`, Loki
`3.7.6`, and Mimir `3.1.4` semantic profiles accept their exact healthy response
contracts and reject degraded or non-ready bodies.

Guarded Alloy initial-start qualification is a separate opt-in lane:

```bash
PLATFORM_TOOLS_TEST_SOURCE=/absolute/path/to/reviewed/public/platform-tools \
PLATFORM_ALLOY_TEST_IMAGE=sha256:<reviewed-local-config-dev-image-id> \
  bash tests/integration/test-alloy-initial-activation.sh
```

It uses actual Rocky systemd and the locked Alloy RPM, a protected signer snapshot,
signed stages and direct immutable paths. It tests start/readiness, no-change
replay, failed-start stop/disable and interrupted-intent recovery. Synthetic keys
are prepared separately; it does not qualify live ingestion or renewal. See the
[fixture contract and isolation limits](../tests/fixtures/alloy-initial-activation/README.md).
The helper's Python tests require the generated tools zipapp via the explicit
`PLATFORM_ALLOY_TEST_PKI_ZIPAPP` input in a read-only artifact-mounted test container;
without it they skip. Initial-role default tests use exact-input orchestration
stubs; select the real artifact for parser and binary-publication qualification.
The external-probe/Alloy lane also renders the production Loki output and runs the pinned native
Alloy journal sender against a strict synthetic mTLS receiver. It decodes a
unique journal canary, verifies writer/SNI/Host and HTTP 204 evidence, rejects
wrong CA/hostname/identity, missing certificates and malformed/mismatched keys,
and proves redirects do not contact a second receiver. Real filesystem matrices
exercise Loki preflight in apply/check mode and prove missing-key rejection before
full-role lifecycle mutation. This proves client transport and direct-file
readiness, not real Loki storage, HAProxy role enforcement or signed PKI lifecycle.
The test checks TLS12 configuration/native acceptance with a strict TLS server;
it does not independently test rejection of an obsolete-protocol-only peer.
The same lane executes the rendered read-only PostgreSQL primary collector
against a controlled PostgreSQL 18 `psql` interface. It verifies the exact
certificate-only `verify-full` environment, DNS VIP identity, bounded timeouts,
read-only primary query, exact primary/recovery/malformed/failure handling,
atomic fail-closed textfile publication, and cleanup during timer-only staging
and full role disable, including an in-flight oneshot. This synthetic interface
does not replace a real PostgreSQL 18 server-side `hostssl` `cert` acceptance
test, production VIP routing, dedicated database-role qualification, or deployed
observer acceptance.
It also runs the rendered Garage semantic canary through a controlled mTLS S3
fixture that independently recomputes SigV4. The lane verifies exact pre-delete,
PUT `200`, GET `200`, per-run payload digest, and DELETE `204` behavior plus
digest mismatch, rejected PUT, ambiguous cleanup, staged activation, timer
lifecycle, and fail-closed textfile cleanup. This fixture does not replace the
exact Garage `2.3.0` through HAProxy `3.0.5` end-to-end gate, private per-host
bucket/access-key grants, production DNS/VIP routing, or the high-frequency
ten-second interruption acceptance harness.

`make test-monitoring-artifact-identities` is a Phase 0 identity check for the
exact Garage, Loki, Mimir, and Grafana image candidates recorded in
`tests/fixtures/monitoring-artifacts/candidates.json`. It resolves each mutable
qualification tag from one registry response, verifies the locked index and
Linux/AMD64 manifest digests, pulls through the immutable index reference, and
checks platform, configured user, entrypoint, command, and native version output
under a read-only, capability-free container. The same lock records Alloy's
exact RPM identity and distinguishes normally stabilized candidates from recent
patches selected for focused qualification under the security-update policy. This
target proves artifact identity only; it does not prove Garage S3 semantics,
Loki/Mimir/Grafana compatibility, signatures, provenance, or production
readiness.

`make test-monitoring-garage-cluster` forms an invocation-local Garage `2.3.0`
cluster from the locked immutable image. It runs three explicit non-root,
read-only-root containers in distinct zones, commits one RF=3 consistent layout,
and uses real AWS Signature Version 4 requests to verify object operations,
query signing, ranges, wrong-secret rejection, and denied cross-bucket read,
write, and delete behavior without side effects. It then requires read/write
continuity with one node stopped, a `503` without quorum plus post-recovery object
absence, and full three-node health after restart. This disposable lane does not
prove Loki/Mimir compatibility, HAProxy TLS forwarding, data-volume replacement,
partition behavior, disk-full or corruption recovery, backup/restore, or
production capacity.

`make test-monitoring-garage-loki` extends that exact RF=3 lane with Loki
`3.7.6` in isolated single-process `target=all` mode. It sends a native log
canary, queries it, flushes TSDB data to a dedicated Garage bucket, then starts
Loki with empty local state and requires the canary to remain queryable from
Garage-backed storage. Cross-bucket denied writes in both credential directions
must remain absent. The harness-only settings disable Loki tenancy, use one
in-memory ring member, and use plaintext S3 on the invocation-local network;
they are not deployment defaults and do not prove the planned three-node Loki
ring, retention, compaction, or failure behavior.

`make test-monitoring-garage-loki-cluster` is a separate opt-in extension of
the same Garage bootstrap. It runs the locked Loki `3.7.6` index digest
`sha256:efd47c67f9bac88ca29bcf8cb997d9ab29d1848bd0aff579282295542a745952`
as three hardened `target=all` containers with stable identities and distinct
persistent WAL, token, and compactor paths. The check requires all three
`/ready` endpoints, exact member names from the JSON memberlist response, and
three active ingester, scheduler, ruler, and compactor ring members from
metrics. It also requires exactly one process to report the stable active
compactor metric. A canary written to one node must be queryable through
another; after a retained-state node is stopped and both survivors report it
unhealthy, a second write must succeed and both canaries must remain queryable
through the other survivor. Restarting the same
container must preserve its token hashes, rejoin without a manual memberlist
operation, restore all readiness and ring evidence, and query both canaries.
The fixture uses separate expired and retained streams, a 24-hour retention
period, and short compactor, deletion, and index-resynchronization intervals. It
requires a compactor-produced TSDB index, successful compaction, retention-marker
and sweeper metrics, and a reduced Garage chunk count while both current
canaries remain queryable. The lane then restarts all three members with empty
local state and requires both retained canaries to recover from Garage while the
expired canary remains absent. Disabled tenancy, plaintext internal S3, short
failure-detection and lifecycle timing, local ruler storage, and the isolated
bridge are harness-only settings, not deployment defaults. The lane does not
prove production retention periods, TLS or authentication, partitions,
replacement, capacity, backup/restore, disk-full, or corruption behavior.

`make test-monitoring-garage-mimir` extends the RF=3 lane with three hardened
Mimir `3.1.4` `target=all` containers using stable memberlist identities,
distinct zones and local state, and replication factor three for the ingester,
store-gateway, and integrated Alertmanager rings. A dependency-free Prometheus
remote-write client sends one canary under full health and another while one
member is stopped; cross-node queries must return both. The stopped container
must retain its ingester and store-gateway token hashes, rejoin all six checked
rings, and query both canaries after restart. The lane also requires ruler alert
delivery, replicated mutable Alertmanager silence state, complete TSDB block
objects covering the node-loss write, and recovery of both canaries, ruler and
Alertmanager configuration, the silence, and the alert after all three local
state directories are erased. A separate canary initially nine minutes old must
first produce a complete block under a fixture-only 10-minute retention policy.
The lane requires a successful multi-block compaction event, a retention mark
whose block and `maxTime` match that canary, a positive block-cleaner metric, an
exact-ULID physical deletion event, and absence of both the block-local and
global-marker Garage objects. Current samples must remain queryable, and the
fresh-state restart must recover them without recovering the expired sample.
Separate least-privilege Garage credentials and buckets isolate blocks, ruler,
and Alertmanager storage and all cross-bucket writes must remain denied and
absent. Disabled tenancy, short synchronization, deletion, retention, and
failure-detection intervals, and plaintext S3 on an invocation-local bridge are
harness-only settings, not deployment defaults. The lane does not prove
production retention periods, concurrent-writer conditional semantics,
partitions, replacement, capacity, backup/restore, disk-full, or corruption
behavior.

`make test-monitoring-grafana-postgresql` runs a three-member qualification with
the locked Grafana `13.1.3` image against published Linux/AMD64
`postgres-patroni` `0.2.1`, containing PostgreSQL `18.6`, Patroni `4.1.4`, and
pgBackRest `2.59.0`. The authoritative image identity is the digest-only
reference recorded in
`tests/fixtures/monitoring-artifacts/postgres-patroni.json`; the mutable release
tag is metadata and is never pulled or used as a deployment identity. The lane
pulls the immutable reference with an empty registry auth file, verifies its
digest, platform, runtime user, entrypoint, command, source/revision/version,
component digest, and curated-runtime labels, then uses the inspected image ID
with `--pull never`. It first starts a separate process that must
reject an untrusted PostgreSQL CA, then starts all three Grafana members against
one empty database and requires exactly 713 unique successful migrations with
no failed migration. The lane
deliberately holds Grafana's PostgreSQL advisory migration lock and requires a
restarted contender's structured log to report lock acquisition failure. It
then releases the lock under a bounded 20-attempt `on-failure` restart policy
and requires duplicate-free migrations before all three processes become
healthy. The lane creates a dashboard through Grafana's HTTP API, requires it
from every member, proves two-member continuity while one Grafana process is
stopped, and then recovers that member. It also recreates one Grafana process
with empty local state, disconnects PostgreSQL from the application network,
observes database degradation, reconnects PostgreSQL, and requires all three
Grafana processes and the dashboard to recover. The invocation-local bridge
and PKI, single PostgreSQL member, direct application ports, generated
credentials, and short timeouts are harness-only settings. The lane pulls the
immutable Grafana, etcd, and PostgreSQL references. It does not prove PostgreSQL
HA failover or process restart, HAProxy/VIP behavior, production PKI,
backup/restore, capacity, or managed-host deployment. The PostgreSQL release
lock records verified managed-key destination signing, a non-authoritative
mutable tag, and release-authority provenance without an independent builder;
those limitations must remain visible in downstream acceptance.

The stopped-only PostgreSQL role has a separate focused suite:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 240s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_postgres.py
```

`bash tests/integration/test-monitoring-postgres-stage.sh` renders the shipped
staging templates, inspects the cached immutable runtime, checks its parser and
temporary runtime mounts, and dry-runs Rocky's Quadlet generator. It never starts
Patroni/PostgreSQL or initializes a database. The full native validator currently
rejects required quorum mode, and the daemon's peer REST client disables hostname
matching despite `ctl.insecure: false`. The lane asserts and reports these known
blockers: exit zero is rendering/blocker-detection success, not native validation
or activation qualification. See [Monitoring PostgreSQL](../roles/monitoring_postgres/README.md#qualification-handoff)
for image prerequisites, synthetic-network limitations and cleanup behavior.

`make test-openbao-haproxy-rocky` installs the approved exact HAProxy `3.0`
package in a disposable Rocky systemd container. It verifies check mode, exact
package downgrade, atomic candidate preservation, staged/active/disabled
lifecycle, reconciled firewall policy, strict active-only TLS backend selection
and switch, hostname rejection, and restricted built-in metrics.

`make test-monitoring-haproxy-capabilities` is an offline policy and Phase 0
mechanism check, not a production role test. It renders the role-owned candidate,
validates it natively, installs exact HAProxy `3.0.5` in a disposable Rocky
container, and uses synthetic, invocation-local certificates and services to
exercise global frontend mTLS, CRL rejection, exact RFC2253 subject-DN maps,
method/path separation, Grafana host/method policy, representative SigV4 input
preservation, tenant-header replacement, backend mTLS plus CA/SNI/name
verification, raw PostgreSQL TCP selected by a separate Patroni HTTPS `/primary`
check, restricted metrics, and native candidate rejection. The contract forces
HTTP/1.1. Private service/health ports, backend identities, and observed
Loki/Mimir/Alertmanager/operator route allowlists remain private production
inputs. Fixture PKI does not replace `platform-tools`:
real CA state and issued service material stay outside Git and use the maintained
`platform-tools` workflows.

`make test-monitoring-etcd-image` is also a Phase 0 qualification check. It
resolves the official etcd `3.6.14` multi-platform index and `linux/amd64`
manifest from one registry response, then pulls the selected platform through
the immutable index reference and rejects malformed configuration. It runs one
disposable member as explicit UID/GID `10001`, with no capabilities and a
read-only root filesystem, before checking liveness, readiness, legacy health,
and an invocation-local write/read. The official image declares root as its
default user, so future Quadlets must retain the tested explicit override.

`make test-monitoring-etcd-cluster` extends that local-only evidence with three
independently persisted members on an internal Podman network and invocation-local
synthetic PKI. It requires peer and client mTLS, rejects a client without a
certificate, verifies three voters and one leader, proves writes continue after
leader loss, confirms the restarted member reuses its data directory and catches
up acknowledged data, and requires that no write is acknowledged while two
members are stopped. A timed-out proposal may still commit after quorum returns.
The check does not qualify snapshots, member replacement, real PKI, target
networking, or Patroni behavior.

`make test-monitoring-etcd-rocky` converges the inactive role in a privileged
disposable Rocky systemd container. It requires the dedicated data mount,
verifies check-mode non-mutation, pulls and inspects the exact image, natively
probes the complete mTLS candidate, publishes an immutable bundle, generates a
disabled Quadlet, reconciles offline firewalld policy, preserves pre-existing
data, rejects an invalid certificate without moving the current pointer, and
requires second-run idempotency. It does not initialize or start etcd, exercise
target SELinux enforcement, or replace private three-node staging evidence.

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

Operational and interactive dev-container commands mount this repository writable at `/workspace`. If
`../platform-private` exists next to the repository, it is mounted read-only at
`/platform-private` so the default relative private paths still work from
`/workspace`. If `~/.config/platform-infrastructure` exists, it is mounted
read-only under the container home so env files that derive outside-Git secret
paths from `$HOME` continue to work.

Automated lint and default test targets use the sanitized profile described
above instead of these operational mounts. Host-Podman integration targets stay
outside the dev container, remain opt-in, and use the Bash drivers under
`tests/integration/`.

See [Operator Runbook](operator-runbook.md) for the full homelab and dev bring-up sequence.

## Managed Host Requirements

Managed hosts need:

- Linux with systemd
- Python 3 for Ansible execution
- SSH access for the Ansible user
- sudo or root privilege escalation
- outbound HTTPS access or a configured corporate proxy/mirror for external CLI downloads
- writable `/usr/local/bin`, `/usr/local/sbin`, `/usr/local/lib/bastion`, `/etc/bastion`, and `/etc/systemd/system`

The `k8s-bastion-access.yml` playbook applies `podman_host` for Podman and its
kernel prerequisite, then `k8s_bastion_access` installs the remaining OS and
runtime support packages.
