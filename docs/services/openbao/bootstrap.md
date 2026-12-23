# OpenBao Bootstrap and Credential Custody

Use one approved three-node cluster. Start with [pristine preparation](../../openbao-preparation.md)
and complete [per-node issuance, install and test](../../openbao-initial-deployment.md)
or the applicable existing operator workflow. This page covers the attended
ceremony and the controller Make entry points. Choose the corresponding CI or
operator action once; never start twice or send the ceremony through CI.

## Start the Sealed Cluster

Confirm that inactive staging and the selected certificate workflow have
finished on all three nodes. Keep services stopped and disabled. For an
attended start, set `openbao_bootstrap_ready: true` privately and run:

```bash
make start-openbao-bootstrap ENV=dev LIMIT=openbao
```

The command is non-interactive. Its private readiness gate, explicit
full-cluster limit, canonical member resolution, and immediate evidence
revalidation must all pass before it leaves three uninitialized sealed processes
running without boot enablement. It never handles Shamir shares or the initial
root token. Two approved custodians must then:

1. Initialize exactly one approved node with five shares and threshold three.
2. Store all five shares and the initial root token in approved outside-Git custody.
3. Unseal all three nodes with three distinct approved shares.
4. Verify the declared `file-audit-1` device writes `/openbao/audit-1/audit.log`.
5. Verify the declared `file-audit-2` device writes `/openbao/audit-2/audit.log`.
6. Create the status policy and manually rotated token below, then store the
   token in the owner-private file referenced by `openbao_status_token_src`.
7. Keep the initial root token in approved custody until named administrator
   authentication is configured and verified; the status token is not an
   administrator identity.

Do not put shares or the root token in command-line arguments, shell history,
Ansible variables, task output, or repository files. Use an approved interactive
OpenBao CLI session and custody procedure.

## Initialize and Unseal

Run initialization exactly once, on the approved first node, from a terminal
that is not recorded. Replace the placeholders with that node's certificate DNS
name and configured backend port:

```text
sudo podman exec -it openbao bao operator init \
  -address=https://<first-node-dns>:<backend-port> \
  -ca-cert=/openbao/config/tls/ca.crt \
  -key-shares=5 \
  -key-threshold=3
```

The command prints five Shamir unseal shares and one initial root token. Before
closing the terminal or continuing:

- place all five shares and the initial root token directly into approved
  outside-Git custody;
- keep the material off the OpenBao nodes and separate from Raft backups;
- avoid a plaintext file containing all five shares; and
- distribute access so one person cannot retrieve three shares when dual
  control is required.

If fewer than three shares were retained, stop. Do not initialize another node
or place data in the cluster; use the separately authorized reset procedure.

After initialization, run the following command three times on each cluster
node. Enter one distinct share at each hidden prompt, using any three of the
same five shares for every node:

```text
sudo podman exec -it openbao bao operator unseal \
  -address=https://<node-dns>:<backend-port> \
  -ca-cert=/openbao/config/tls/ca.crt
```

Do not append a share to the command. Command arguments can be exposed through
shell history, process listings, auditing, or session logs. Verify each node
after its third share:

```text
sudo podman exec openbao bao status \
  -address=https://<node-dns>:<backend-port> \
  -ca-cert=/openbao/config/tls/ca.crt
```

Each node must report `Initialized` as `true`, `Sealed` as `false`, storage type
`raft`, and HA enabled. Back up OpenBao data separately with reviewed Raft
snapshot procedures; unseal shares are necessary recovery material but are not
a data backup.

## Verify Audit Devices

The role declares both required file audit devices in `audit.hcl`; do not enable
them through the API. After initialization and unseal, verify the replicated
configuration from an approved root session:

```bash
bao audit list -detailed
```

Both paths must be present as replicated file devices with the exact file paths
listed above. An already-running process needs a `SIGHUP` after the managed
audit configuration is installed; a new process loads it at startup.
If either path was previously created through the API, stop: OpenBao cannot
adopt it as declarative configuration. Use a reviewed migration before installing
or reloading `audit.hcl`.

### Migrate a Legacy Pending Cluster

For a pending cluster created before the declarative audit configuration was
installed, first use an approved root session to run `bao audit list -detailed`.
Proceed only when it confirms that no API-created audit devices exist. Set
`openbao_audit_migration_ready: true` in private inventory. This gate both
authorizes the migration and attests to the conflict-free root-session check.
Run the read-only preflight first:

```bash
make migrate-openbao-audit ENV=dev LIMIT=openbao EXTRA_ARGS=--check
```

If it succeeds, apply the already-authorized migration without another prompt:

```bash
make migrate-openbao-audit ENV=dev LIMIT=openbao
```

The playbook validates and installs `audit.hcl` on all three nodes, sends
`SIGHUP` to each existing container without restarting it, verifies both audit
files, exact per-node reload journal evidence, and initialized unsealed health,
and adds the audit checksum to each pending marker. Rerun
`bao audit list -detailed` from the approved root session and require exactly
`file-audit-1/` and `file-audit-2/` with the declared file paths. Then set
`openbao_audit_migration_ready: false`. The root token and Shamir shares never
enter Ansible.

## Create and Rotate the Status Token

After initialization and audit verification, use the approved, unrecorded
administrator session to create the dedicated status policy. Verify it before
requesting a non-renewable orphan service token with a 90-day maximum lifetime.

```bash
bao policy write platform-config-status - <<'EOF'
path "sys/storage/raft/configuration" {
  capabilities = ["read"]
}

path "sys/audit" {
  capabilities = ["read", "sudo"]
}
EOF
```

```bash
bao token create \
  -display-name=platform-config-status-dev \
  -policy=platform-config-status \
  -no-default-policy \
  -type=service \
  -orphan \
  -renewable=false \
  -ttl=2160h \
  -explicit-max-ttl=2160h \
  -format=json
```

The JSON response contains the token and its accessor; never paste it into chat,
shell history, CI output, or a repository file. OpenBao can cap the requested
TTL at the effective token-auth or system maximum. Require the response's
`auth.lease_duration` to equal `7776000` seconds before recording a 90-day
rotation date. If it is lower, use the observed lifetime or review the auth
mount configuration separately; do not tune a global TTL merely to satisfy this
runbook.

On the controller workstation, use the approved secret store to install
`auth.client_token` as an owner-only `0600` file. For the default dev path,
use a private Bash terminal with tracing disabled and a trusted, owner-only
parent directory. The example replaces the status file only after a nonempty
entry and successful write. Coordinate with other operators before replacing it.

```bash
(
  set +x
  set -euo pipefail
  umask 077
  dest="$HOME/.config/platform-infrastructure/config/openbao/dev/status.token"
  IFS= read -rsp 'OpenBao status token: ' token
  printf '\n'
  [[ -n $token && $token != *[[:space:]]* ]]
  tmp=$(mktemp "$dest.XXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  printf '%s' "$token" > "$tmp"
  mv -T -- "$tmp" "$dest"
)
```

Keep the accessor and expiration time in approved operational custody without
the bearer token. Private inventory references, but never contains, the token:

```yaml
openbao_status_token_src: >-
  {{ lookup('ansible.builtin.env', 'PLATFORM_INFRASTRUCTURE_CONFIG_DIR') }}/openbao/dev/status.token
```

Set a rotation reminder before the observed expiration. For rotation on an
active dev cluster, issue a new orphan token, replace the protected file
and run `make status-openbao ENV=dev LIMIT=openbao`. Require successful
verification across all three members before revoking the old token by
accessor from an administrator session. Expiration prevents status checks
with that token. Issue a replacement with the retained root or named
administrator identity. The status token cannot create its own replacement.

## Complete Bootstrap

Set `openbao_bootstrap_complete_ready: true` only after the ceremony and status
token setup. If the controller is restricted to SSH management, explicitly select
`openbao_bootstrap_status_via_ssh: true` on all three hosts and approve transient
use of the limited token on the elected active node. See the
[fixed SSH-local completion path](../../../roles/openbao_status/README.md#ssh-local-bootstrap-completion)
for its native SSH/pipelining, CA and complete-pending-signature requirements.
Default `false` preserves controller-side status and its existing recovery
semantics. This option does not migrate subsequent edge or rolling checks.
Run the read-only qualification first:

```bash
make complete-openbao-bootstrap ENV=dev LIMIT=openbao EXTRA_ARGS=--check
```

If it succeeds, apply the already-authorized completion without another prompt:

```bash
make complete-openbao-bootstrap ENV=dev LIMIT=openbao
```

The readiness gate authorizes normal mode and attests to the completed five-share, threshold-three
custody ceremony and status-token setup. Completion immediately revalidates all
pending evidence, requires two exact audit devices and stable three-voter
status, and only then enables OpenBao at boot. The controller path can
recover missing markers only while at least one surviving signed marker anchors
the original guarded start. SSH-local completion requires all three pending
signatures. After success, set the normal private service
contract to `openbao_service_enabled: true` and
`openbao_service_state: started`, and close both bootstrap readiness gates.

Confirm [active status](../../operator-runbook.md#active-openbao-maintenance)
before planning [edge activation](edge.md). If a check fails or evidence is
incomplete, keep the markers and review recovery before proceeding.
