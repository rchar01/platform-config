# Initial Monitoring etcd PKI

Four fixed playbooks prepare one monitoring member's certificate exchange,
generate its key and signed request locally, install the authenticated response,
and report certificate-file status. They reuse the existing offline signer and
schema-2 exchange, following OpenBao's separation of file installation from
service lifecycle work.

This is an **initial, pre-consumption filesystem workflow**. Installed versions
are root-only. The separate [stopped etcd handoff](monitoring-etcd-stopped-stage.md)
now connects them to configuration/Quadlet source files after all-host admission.
The existing `monitoring-etcd.yml` route still expects controller PKI sources.
These initial PKI playbooks do not select configuration, generate a Quadlet, reload
systemd, start a service, bootstrap a cluster, or rotate certificates.

## Scope and Prerequisites

The separate [initial host-preparation entry](monitoring-etcd-host-preparation.md)
can prepare tooling and the image before this workflow. It does not establish
signer/trust/transfer readiness or authorize certificate operations.

Each invocation requires an explicit limit naming **one literal inventory host**.
The `monitoring` group must declare exactly three coherent etcd members, with
unique names, IPv4 addresses, DNS names, targets and PKI service identities.
All three declare `monitoring_etcd_enabled: true`,
`monitoring_etcd_contract_ready: true`, disabled/stopped service intent, and false
bootstrap/activation readiness. The selected member's address must actually be
local. These are cohort-wide inventory checks and selected-host native checks,
not observations of every host's runtime.

The selected Rocky 10 host must have:

- An existing empty XFS mount at `/srv/monitoring/etcd`, with `rw,nosuid,nodev`.
  Existing root-owned `0700`/`0755` or runtime `10001:10001` `0700` ownership is
  admitted. No storage changes occur.
- Absent etcd units, generated services, Quadlets, bootstrap state, processes and
  containers. `/etc/monitoring/etcd` may be absent or a safe empty directory.
  Loaded, enabled, masked, unknown or unreadable service state fails admission.
- Preinstalled Python with `cryptography`, OpenSSL, `ssh-keygen`, Podman,
  systemd observation tools, `findmnt` and `ip`.
- A protected root-owned `0600` Ed25519 requester key matching the reviewed
  requester trust, and an existing non-root transfer UID with traversal access.
- Protected existing parents for the selected PKI roots, requester key,
  `/usr/local/libexec`, `/etc/platform-config` and exchange root. Preparation
  creates only the fixed exchange parents and identity trust beneath them.

Keep lifecycle operations and out-of-band edits excluded throughout each
operation. The native helper's state and pending/version-parent locks coordinate
supported PKI operations; they do not lock arbitrary service or filesystem work.
SSH/SFTP account setup and real transfer authorization remain separate prerequisites.

## Private Inputs

Use the existing `pki_host_local_certificate_*` variables; optional defaults are
resolved separately and never replace explicit inventory values.

| Input suffix | Required value or meaning |
| --- | --- |
| `operation`, `profile`, `service_adapter`, `transport` | `issue`, `etcd-node-p384-sha384-v1`, `etcd-file-v1`, `filesystem` |
| `service` | Unique canonical signer-inventory service for this member |
| `target`, `requester_principal` | Exact inventory hostname |
| `response_principal`, `inventory_sha256` | Reviewed response signer and exact signer-inventory digest |
| `common_name` | Exact `monitoring_etcd_node_dns` |
| `dns_sans`, `ip_sans` | Exact ordered signer-inventory SANs; CN must appear literally in DNS; IP list is empty or the member's IPv4 address |
| `validity_days` | Explicit integer `1..365000`; approved monitoring policy selects `2192` |
| `minimum_remaining_lifetime_seconds` | Explicit positive integer admission minimum |
| `request_ttl_seconds` | Integer `1..604800`, default `3600`; choose for the offline turnaround before requesting |
| `current_cert_sha256`, `current_cert_path` | `none` and empty string; structured client-subject inputs stay empty |
| `state_root`, `pending_root`, `versions_root` | Protected disjoint paths; pending/version basenames must be `tls-pending`/`tls-versions` |
| `request_signing_key_path` | Preprovisioned protected requester key |
| `trust_id`, `trust_sources`, `trust_paths`, `trust_sha256` | Exact four-file schema-3 trust; target paths are `<state-root>/trust/<trust-id>/<name>` |
| `filesystem_exchange_root`, `filesystem_owner_uid` | Fixed exchange parent and existing non-root transfer UID |
| `reviewed_ca_source`, `reviewed_ca_sha256` | Reviewed exact intermediate-then-root PEM chain and its digest |
| `reviewed_ca_target_path`, `reviewed_ca_mode` | `/etc/platform-config/monitoring-etcd-ca.crt`, string `0644` |

Public controller trust/CA sources are bounded, single-link, current-user-owned
`0600` files outside Git. Preparation validates signatures, chain validity, the
intermediate's required subject key identifier and requester/signer policy
semantics before writes. The issuer chain must cover the requested leaf lifetime;
the signer's additional issuer margins still apply. The unchanged 1825-day
intermediate default cannot issue the approved 2192-day leaves.

PKI roots must be disjoint from the exchange, helpers, requester key, validation
CA, service configuration and data. Keep `monitoring_etcd_tls_ca_src`,
`monitoring_etcd_tls_cert_src` and `monitoring_etcd_tls_key_src` empty for this path.
The reviewed validation CA is a separate file, not a global trust-store update.

## Fixed Workflow

Use reviewed private inventory through the normal environment wrapper. The
following `dev`/`monitoring-01` names are examples; repeat each approved operation
sequentially for the three declared members.

```bash
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-pki-prepare.yml LIMIT=monitoring-01
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd-pki-prepare.yml LIMIT=monitoring-01

make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-pki-request.yml LIMIT=monitoring-01
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd-pki-request.yml LIMIT=monitoring-01
```

Preparation admits absent or byte-exact helpers, installs reviewed trust and CA,
and runs a **real second preparation**, read-only post-check and native
`request --check`. It generates no leaf key or CSR. Retained identity trust
requires complete exact preparation; partial/foreign trust or missing prepared
components fail before copies. Never rerun preparation after requesting.

Request creates P-384 key material only on the target, a SHA-384 CN/SAN-only CSR
and a signed request bound to the inventory digest and expiry. It exports only
`tls.csr`, `request`, `request.sig` under
`<exchange-root>/<service>/requests/<request-id>/`, and precreates the matching
`responses/<request-id>/` directory. Payload directories/files are owned by the
transfer UID, with modes `0700`/`0600`. Exact pending-request replay reauthenticates
and reuses the same key and ID. Requesting after installation is rejected.

Retrieve the three public files through separately provisioned access. Perform
attended approval/signing and `platform-pki certificate-export` using the existing
[offline exchange](pki-exchange-setup.md). Return exactly `artifact`, `tls.crt`,
`ca-chain.crt`, `fullchain.crt`, `response`, `response.sig` to the precreated
response directory. The controller never receives payloads or leaf keys.

```bash
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-pki-install.yml LIMIT=monitoring-01
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd-pki-install.yml LIMIT=monitoring-01
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-pki-status.yml LIMIT=monitoring-01
```

Installation authenticates the signed request/response, exact inventory and trust,
CSR/key/leaf bindings, six-extension dual-EKU profile, exact duration, remaining
validity and current CA-chain bytes before publication. It stages on the versions
filesystem and atomically publishes eight root-owned `0600` files inside a `0700`
`<versions-root>/<request-id>/` directory. It requires a **real zero-change second
install** and authenticated read-only installed status. Transfer payloads are
retained; the helper does not clean transfer-owned files.

All check modes are read-only, including fresh preparation. Status is read-only
in normal mode too and reports authenticated files, not running etcd health.
An expired request blocks first publication; an exact installed version may
replay only after current reauthentication. Unknown stages, incomplete versions,
unsafe metadata, conflicting payloads or partial responses fail closed and remain
for reviewed recovery. There is no automatic cleanup, reset or retry route.
After the stopped handoff, use its full-cohort check to observe source-file state;
these single-host PKI entries retain their initial pre-consumption guard.

## Implementation and Verification

`platform-monitoring-etcd-pki` is a fixed target-local helper. It reuses the
unchanged `platform_pki_certificate.py` protected I/O/cryptographic primitives and
the existing trust helper. The existing OpenBao receipt-bound five-file package
remains byte-identical; this is not a migration of the older server/client
lifecycle helpers or an etcd GitLab target adapter.

Focused tests use the sanitized development container:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 600s \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_etcd_pki_helper.py \
  tests/python/test_monitoring_etcd_pki.py \
  tests/python/test_monitoring_etcd_pki_boundary.py
```

An opt-in native interoperability proof uses exact public helper bytes and the
generated offline signer, verifies artifact/source freshness, performs transfer
as a distinct non-root UID, and checks actual install/replay/status. It requires
a preloaded immutable config test image, read-only source mounts, no network and
disposable tmpfs state:

```bash
PLATFORM_TOOLS_TEST_SOURCE=/absolute/public/platform-tools \
PLATFORM_PKI_INTEROP_TEST_IMAGE="sha256:${IMAGE_ID:?set the reviewed local image ID without prefix}" \
  bash tests/integration/test-monitoring-etcd-pki-interop.sh
```

Native signer interoperability and synthetic orchestration do not establish
managed-host/SELinux behavior, real SSH/SFTP delivery, etcd consumption, cluster
health or private CI qualification. The separate stopped handoff publishes source
files; runtime preparation, isolated configuration/TLS validation and target-local
bootstrap remain separately reviewed work.
