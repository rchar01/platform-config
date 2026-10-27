# Monitoring PostgreSQL

`monitoring_postgres` stages the first, stopped PostgreSQL/Patroni configuration
on exactly three monitoring hosts. It is disabled by default. The fixed entry
point is `playbooks/monitoring-postgres.yml`, with linear execution and an
all-host read-only preflight before either file is written.

The pinned release is PostgreSQL 18.6, Patroni 4.1.4 and pgBackRest 2.59.0:
`codeberg.org/rch/postgres-patroni@sha256:d8146b724297381532a7f0b6dcaefd114de4350785e4ac493237ab3202c061d8`.
See the [artifact lock](../../tests/fixtures/monitoring-artifacts/postgres-patroni.json)
and [published runtime contract](https://codeberg.org/rch/postgres-patroni/src/commit/923c59323cceb620ad6cc7dfa1c2e57718d1c0ce/README.md).

## Preconditions And Interface

Select exactly the complete three-member `monitoring` inventory group, with no
additional hosts. Use `--limit monitoring` when the inventory also contains other
hosts; an omitted limit selects the whole inventory and is rejected in that case.
Global selection is checked before target preflight even when the localhost play
is filtered out. Set
`monitoring_postgres_enabled: true` on every member. Run only the fixed playbook;
exclude concurrent staging, other lifecycle work and all out-of-band changes
throughout preflight and publication. There is no lifecycle lock or journal.

Required private inventory inputs:

| Input | Contract |
| --- | --- |
| `monitoring_etcd_cluster_members` | Existing dedicated DCS's exact three `name`/IPv4 `address`/direct `dns` entries, identical on all hosts. |
| `monitoring_etcd_node_name`, `monitoring_etcd_node_address`, `monitoring_etcd_node_dns` | Exactly one different member tuple per inventory host. |
| `monitoring_postgres_scope` | Same explicit lowercase cluster name on all three hosts; fixed namespace `/monitoring-postgres/`. |
| `monitoring_postgres_port` | Explicit integer backend port, 1024–65535, excluding etcd `2379`/`2380`, HAProxy frontend `5432`, and the REST port. Public default `0` rejects staging. |
| `monitoring_postgres_rest_port` | Explicit integer backend port, 1024–65535, excluding etcd `2379`/`2380`, HAProxy frontend `5432`, and the database backend port. Public default `0` rejects staging. |
| `monitoring_postgres_dns` | Shared database service hostname, identical on all three hosts, distinct from their direct DNS names. Canonical lowercase FQDN; empty default rejects staging. |
| `monitoring_postgres_client_cidrs` | Identical nonempty reviewed IPv4 CIDR list; canonical networks, no `/0`. |
| `monitoring_postgres_pki` | Exactly `server`, `peer`, `etcd`. Server has exactly `ca_file`, `ca_sha256`, `cert_file`, `key_file`; peer and etcd each additionally require `subject_dn`. |

All hosts must agree on both backend ports. HAProxy keeps the public PostgreSQL
frontend on `5432`; private `monitoring_haproxy_backends.postgresql.port` and
`.health_port` must match the database and REST ports respectively. Select ports
that also avoid other co-located listeners, including HAProxy metrics. Staging
validates its own port contract; it does not configure HAProxy or probe listeners.
Use the same `monitoring_postgres_dns` for HAProxy's PostgreSQL service hostname
and database clients using `sslmode=verify-full`.

The selected local IPv4 must actually be assigned on the target, as observed by
the bounded read-only `ip -j -4 address show` check. A coherent inventory tuple
and matching certificate alone do not establish that host binding. This check
does not establish routing, DNS resolution or endpoint reachability.

The target must already have Rocky 10, rootful Podman, Python 3, OpenSSL,
`ip`, `findmnt`, systemd, and the exact digest-reference image preloaded and previously
verified against its release trust evidence. Staging inspects local image
identity; it does not repeat signature verification or pull anything.

Preprovision these directories and files:

- `/srv/monitoring/postgresql/data` and `/srv/monitoring/postgresql/wal`:
  independent mounts on different devices, `rw,nosuid,nodev`, UID/GID `26:26`,
  mode `0700`, completely empty. Any content, including `PG_VERSION`, control,
  WAL, `patroni.dynamic.json`, or filesystem recovery directories, rejects staging.
- `/etc/monitoring/postgres`: root:`26`, `0750`, containing only the credential
  file and optionally the exact already-staged `patroni.yml`.
- `/etc/containers/systemd`: root-owned, protected directory, already present.
- `/etc/monitoring/postgres/credentials.env`: root:root `0600`, as below.
- Direct immutable PKI files outside the config/data trees. No symlinks or
  `current`/`latest` selectors. CA/certificate files are root:root `0644` or
  root:`26` `0640`; private keys are root:`26` `0640`. All files are regular,
  single-link and bounded to 128 KiB. All ancestors are root-owned real
  directories without group/other write access.

The role writes only `/etc/monitoring/postgres/patroni.yml` (root:`26` `0640`)
and `/etc/containers/systemd/monitoring-postgres.container` (root:root `0644`).
An existing file must already match the exact candidate bytes and metadata;
candidate bytes have the same 128 KiB bound as replay reads. Drift and unknown
files are rejected without repair. Exact source-file replay
is zero-change, including recovery after publication of just one of the two
files. Every replay revalidates all three hosts.

No systemd daemon-reload is issued. The service must be `not-found`, inactive
and dead with empty unit-file/source/fragment state. A generated or loaded unit
belongs to a later lifecycle lane and rejects this initial staging route, even
if inactive. Any retained service container, matching-image container, data or
config consumer, PostgreSQL/Patroni process, foreign unit or applicable drop-in
also rejects staging. The role never stops an existing database.

## TLS And Credentials

Each leaf must have at least one day remaining, an explicit appropriate EKU,
an authenticated chain to its pinned CA bundle and a matching unencrypted PEM
private key. Encrypted PKCS#8 and traditional PEM keys, including empty-password
encryption, are rejected before OpenSSL key inspection. Server purpose is checked
separately from peer and etcd client purposes. The exact CA-file SHA-256 for each purpose
must agree across the cohort. Certificate bundles may include intermediates;
`ca_file` is the reviewed trust bundle.

- `server`: server leaf for PostgreSQL and REST; its CA also authenticates remote
  PostgreSQL servers and ctl's REST destinations. Requires both the local member's
  exact DNS SAN and the shared `monitoring_postgres_dns` SAN, with separate
  `sslserver` chain/hostname verification for each name. HAProxy passes database
  TLS through, so clients connecting to the shared endpoint see this same leaf.
  Wildcard or CN-only matches cannot replace either required SAN.
- `peer`: client leaf for peer/ctl and replication/rewind. Its CA is the inbound
  REST and PostgreSQL client trust bundle; review application and health-client
  issuance against that trust scope.
- `etcd`: client leaf plus etcd server trust bundle. All three direct endpoints
  use HTTPS on `2379`. The private CA bundle must authenticate both that client
  leaf and the reviewed etcd servers.

Both client bindings require an explicit inventory-authoritative `subject_dn`.
It is compared exactly with `openssl x509 -subject -nameopt RFC2253` output and
must match the existing controlled client grammar:
`CN=[A-Za-z0-9._-]{1,64},OU=[A-Za-z0-9._-]{1,64},O=[A-Za-z0-9._-]{1,64},C=[A-Z]{2}`.
The component bounds and SAN-free client shape come from
[`validate_client_stage.yml`](../pki_host_local_certificate/tasks/validate_client_stage.yml);
the full-DN grammar is also used by
[`initial_activation.py`](../grafana_alloy/filter_plugins/initial_activation.py).
Client checks use `sslclient`, explicit clientAuth EKU, chain, key and validity
validation, without hostname or SAN requirements. This accepts the no-SAN
identity shape of `client-p384-sha384-v1`; it does not qualify or invoke that
issuance lifecycle. Client DNs must be distinct across hosts, including across
purposes; reviewed peer/etcd reuse on the same host remains possible.

Private bindings may reuse reviewed material, but no shared CA or dual-EKU leaf
is assumed. This is a preprovisioned root-owned, GID-26-readable direct-file
contract, not integration with a PKI staging/selector adapter. No private key is
read by the controller. The Quadlet uses read-only file mounts without `:Z`/`:z`;
review SELinux policy and runtime readability independently before activation.
Staging checks DAC metadata and certificate cryptography, not SELinux execution.

`credentials.env` has exactly three LF-terminated literal assignments:
`PATRONI_SUPERUSER_PASSWORD`, `PATRONI_REPLICATION_PASSWORD`, and
`PATRONI_REWIND_PASSWORD`. Provision distinct generated values for the three
roles, with each role's value consistent across all hosts. Values are 16–256
characters from `A-Za-z0-9_+./=@%-`; blanks, obvious placeholders, duplicates,
quotes, comments, whitespace and extra keys are rejected. Cross-host secret
equality is a provisioning prerequisite, not a staging observation.

Quadlet's **Container** `EnvironmentFile` passes that target-local file to
Podman. Patroni supports these environment values, not `*_FILE`. Passwords
never enter rendered YAML, Quadlet content or Ansible results. Relevant tasks
use `no_log` and file diffs are disabled. Environment credentials remain
accessible to privileged container/process inspection; the root-only source
file does not remove that runtime mechanism's limitation.

### Proposed Database Authentication Contract

The rendered role contract requires client certificates for REST and for all
permitted database TCP connections. Replication and rewind use client-side
`sslmode=verify-full` to verify the **server** identity, and explicit client
certificates. Database HBA entries combine SCRAM with `clientcert=verify-ca`,
using member-derived `/32`s for replication/rewind and the explicit private
CIDRs for applications. This is the role's proposed policy for later bootstrap,
not an observation or declaration of deployed policy.

[PostgreSQL 18's HBA documentation](https://www.postgresql.org/docs/18/auth-pg-hba-conf.html)
supports combining `clientcert` with SCRAM on `hostssl` records. `verify-ca`
requires a trusted client certificate; SCRAM separately authenticates the
database username/password. **It does not map or bind the client DN to the
database username.** Inventory DN validation authenticates the provisioned local
client leaf, not every incoming database client identity. This choice supports
controlled no-SAN client DNs without assuming their CN equals `replicator` or
`rewind_user`; a future per-DN database authorization policy would need separately
reviewed identity mapping. Review the inbound client CA scope accordingly.
Application CIDRs permit any database/user combination that passes these checks
and database privileges; they are not a Grafana-specific role/database allowlist.

The first matching HBA entry governs the connection. Network access for built-in
maintenance users outside the peer entries is rejected before application CIDRs. No
Grafana database or user is seeded. PostgreSQL's local superuser uses its private
Unix socket and peer authentication.

**Upstream limitation:** Patroni 4.1.4's daemon creates
`PatroniRequest(config, True)`. With client credentials present it keeps CA
verification but disables peer REST hostname matching. `ctl.insecure: false`
protects normal ctl requests; it cannot override that daemon call. Provisioning
identity checks are not proof of peer hostname verification during operation. Resolve
this with the runtime owner before claiming verified peer endpoint identity.

## Qualification Handoff

The role never invokes Patroni, initdb, a validation container or any service
action. There are no handlers, dependencies, `[Install]` section, database
initialization or lifecycle markers. Strict quorum durability and PostgreSQL 18
built-in UTF-8 locale settings are rendered for a separately approved bootstrap.

The targeted native lane renders the shipped templates and checks the published
image's parser, runtime versions, container-private writable tmpfs mounts and the
Rocky Quadlet generator without loading or starting a service:

```bash
PLATFORM_POSTGRES_STAGE_TEST_IMAGE='sha256:<reviewed-local-config-test-image-id>' \
  bash tests/integration/test-monitoring-postgres-stage.sh
```

The default test image is `platform-config-dev:latest` (or
`PLATFORM_CONFIG_DEV_IMAGE`). Both it and the exact runtime image must already
exist locally. The fallback generator check uses the cached Rocky `10.1` image
and installs Podman inside a disposable container; report its actual package and
generator versions, not a presumed target-host version. Inputs, data and WAL are
mounted read-only. Temporary runtime directories use container-private sticky
tmpfs mounts writable by UID 26; no host directory is made world-writable.

This lane deliberately detects the two pinned-runtime blockers below. Exit zero
means those assertions and rendering checks passed, **not** that full native
validation or activation is qualified. Its known-blocker output must remain in
the evidence. No application daemon, initdb or real DCS endpoint is used.

To inspect a staged unit separately, use Rocky's installed generator without
loading it into systemd:

```bash
QUADLET_UNIT_DIRS=/etc/containers/systemd \
  /usr/libexec/podman/quadlet --dryrun
```

For the native image check, run the following in a target-local root Bash shell
only after the staged Quadlet has passed the exact-byte preflight. This takes
the mount paths directly from that reviewed file, making data and WAL read-only
for the check. The unique name is for an ephemeral validator, not the service:

```bash
mounts=()
while IFS='=' read -r key value; do
  case "$key" in
    Tmpfs) mounts+=(--tmpfs "$value") ;;
    Volume) mounts+=(--volume "${value%:*}:ro") ;;
  esac
done </etc/containers/systemd/monitoring-postgres.container
name="monitoring-postgres-check-$(python3 -c 'import uuid; print(uuid.uuid4())')"
timeout 45s podman run --rm --name "$name" \
  --pull=never --platform=linux/amd64 --network=host --read-only \
  --user=26:26 --cap-drop=all --security-opt=no-new-privileges \
  --shm-size=128m --entrypoint=/usr/bin/validate-config \
  --env=MALLOC_ARENA_MAX=1 \
  --env-file=/etc/monitoring/postgres/credentials.env \
  "${mounts[@]}" \
  codeberg.org/rch/postgres-patroni@sha256:d8146b724297381532a7f0b6dcaefd114de4350785e4ac493237ab3202c061d8 \
  /etc/patroni/patroni.yml
```

Keep output private, never use `--print`, and clean up only the owned temporary
container if interrupted (`podman rm --force "$name"` for this invocation's
retained validator only). All three direct DCS DNS endpoints must resolve and
be TCP-reachable from the native check; local listen ports must be available.
The shipped helper checks schema, binaries and TCP reachability, not etcd TLS
authentication, cluster identity, or operational durability. Upstream 4.1.4's
validator declares `synchronous_mode` boolean despite runtime quorum support.
The published `0.2.1` image has been observed rejecting the unchanged candidate
with `bootstrap.dcs.synchronous_mode quorum is not a boolean`. Do not replace
`quorum` with a boolean to satisfy that validator. Together with the daemon peer
hostname limitation above, this blocks native qualification and any future
activation route until resolved with the runtime owner. Real networking, SELinux,
PKI lifecycle, bootstrap and HA acceptance remain separate.

Focused offline tests:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container \
  timeout 240s python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_postgres.py
```

These exercise the shipped renderer and Ansible path with target I/O spies,
the production preflight and real OpenSSL certificate validation. They do not
run the pinned image, native systemd generator or managed hosts.
