# Monitoring etcd Stopped Staging

`playbooks/monitoring-etcd-stopped-stage.yml` hands the
[initial target-local PKI installation](monitoring-etcd-pki.md) to the existing
etcd configuration and Quadlet templates. It publishes source files only, across
the complete three-member monitoring cohort.

The fixed route authenticates each installed certificate, publishes a
content-addressed service bundle and its `current` link, and writes the
non-installable Quadlet. It performs a real second apply with zero changes and
a read-only post-check. Ansible check mode reports `fresh` or `staged` without
changing target files.

## Admission

Use an explicit limit selecting exactly the three `monitoring` hosts in one
linear batch. A partial, extra, missing or serial selection fails. Every host
must pass read-only admission before any host publishes files; missing or failed
observations block the entire cohort.

Private inventory must retain the initial PKI bindings and declare:

- `monitoring_etcd_enabled`, `monitoring_etcd_contract_ready`,
  `monitoring_etcd_orchestration_ready` and `monitoring_etcd_converge` as `true`.
- `monitoring_etcd_service_enabled: false`,
  `monitoring_etcd_service_state: stopped`, and false bootstrap/activation
  readiness. The Quadlet must have no `[Install]` section.
- Empty `monitoring_etcd_tls_ca_src`, `monitoring_etcd_tls_cert_src` and
  `monitoring_etcd_tls_key_src`; certificate paths are derived from authenticated
  installed status, not supplied separately.
- The existing fixed etcd image, paths and ports, coherent member/token/logging
  configuration, and integer `pki_host_local_certificate_validity_days: 2192`.
  Unapproved template overrides fail before target I/O.
- One exact reviewed CA chain across all three members. Both authenticated public
  source digests and installed chain checksums must agree.

Each host needs the completed Step 3 helper/trust/CA/requester/transfer
prerequisites and an authenticated installed version. Source pins and installed
helper bytes are rechecked before invoking installed code. The five existing
OpenBao-bound helpers and the Step 3 etcd executable are reused unchanged.

Native admission requires Rocky 10/x86-64, the actual local member IPv4 address,
empty mounted XFS data with `rw,nosuid,nodev`, and the exact preloaded image in
the rootful Podman store. The native probes include `ss` for the fixed
`2379`/`2380` listeners. There must be no etcd unit, generated service, process,
container, listener, bootstrap marker or conflicting source artifact. Scan and
metadata errors fail closed rather than being treated as absence.

`/etc/monitoring` and `/etc/containers/systemd` must already be protected
root-owned directories. `/etc/monitoring/etcd` may be absent or an empty
`root:10001` `0750` directory. Existing content is admitted only as the complete,
exact stopped result of this route. An already loaded/generated unit is outside
this source-only replay boundary, even if inactive.

## Publication and Replay

The existing ordered bundle contract and template bytes are shared with the
controller-source role. The fixed target-local mapping is:

| Authenticated version file | Service bundle file | Ownership and mode |
| --- | --- | --- |
| `ca-chain.crt` | `pki/ca.crt` | `root:root`, `0644` |
| `fullchain.crt` | `pki/tls.crt` | `root:root`, `0644` |
| `tls.key` | `pki/tls.key` | `root:10001`, `0640` |

The bundle also contains `etcd.yml` and `bundle-contract.json`, both
`root:10001` `0640`. Bundle and `pki` directories are `root:10001` `0750`;
all five files must be direct, single-link regular files with exact bytes.
The root-owned `0644` Quadlet is `/etc/containers/systemd/monitoring-etcd.container`.
Private key bytes remain on the target; controller results contain only bounded
metadata/digests. The original root-only PKI version remains unchanged.

The publisher holds the existing PKI shared locks and destination-directory
locks, reauthenticates source files, and uses no-clobber publication. Before
selecting a bundle, it verifies the entire exact tree and source bindings.
Destination ancestry must also be disjoint from PKI and exchange directory
identities; alternate mount paths cannot redirect publication into those trees.
Existing bundles, pointers and Quadlets must already match; drift is rejected
without repair. Unknown candidates, partial publication, foreign generations or
mixed fresh/staged cohort state remain for reviewed recovery. Publication is
not a three-host atomic transaction and has no automatic rollback or retry.

Exclude concurrent PKI, lifecycle and out-of-band edits throughout the operation.
The locks coordinate supported PKI writers and this publisher, not arbitrary
root activity or the older convergence route.

## Commands

After reviewing private inventory and completing initial PKI on all three hosts:

```bash
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-stopped-stage.yml LIMIT=monitoring
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd-stopped-stage.yml LIMIT=monitoring
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-stopped-stage.yml LIMIT=monitoring
```

`dev` is an example environment. Apply includes the second normal execution and
post-check. A complete replay reports `staged` with zero changes. After this
handoff, use the full-cohort check above for stopped-source observation: the
single-host initial PKI playbooks deliberately require pre-consumption state.

## Qualification Boundary

This route does not install packages, pull images, change data ownership,
configure firewall/SELinux policy, reload systemd, stop/start services or run the
existing disposable etcd validator. It reuses the templates and bundle contract,
not the ordinary convergence mutation sequence. File publication and image
metadata inspection are not native etcd configuration/TLS or endpoint validation.

The separate [isolated configuration/TLS test](monitoring-etcd-validation.md)
consumes this exact stopped state. Data/runtime ownership, security policy and
target-local bootstrap provenance still need their separate reviewed handoff.
The existing controller-source staging and bootstrap routes retain their own
contracts; do not fill fictitious controller key paths to bypass those guards.
Source staging does not authorize bootstrap, activation, renewal or rotation.

Focused tests exercise the real shipped task chain and target publisher:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 600s \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_etcd_stopped_stage.py \
  tests/python/test_monitoring_etcd_stopped_stage_native.py
```

The orchestration harness checks real source/CA/requester validation and actual
Ansible-rendered bytes, with status/publication command doubles. Native publisher
tests use real signed certificates and filesystem publication, with controlled
host observations and a namespace GID adaptation. These do not establish live
Podman/systemd/SELinux behavior, real transfer, cluster health or private CI
qualification.
