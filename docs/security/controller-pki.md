# Controller-Managed Certificates

Use this procedure only for services explicitly configured to consume
controller exports. The GitLab and registry names below are examples. For Zot
with target-owned keys, follow the [registry workflow](../registry-host-local-pki-workflow.md).
For OpenBao or monitoring, use [initial deployment](../openbao-initial-deployment.md)
or [monitoring PKI](../monitoring-etcd-pki.md). Never replace a target-owned key
with a controller export.

Run `platform-pki` on the approved PKI workstation with its reviewed private
snapshot. Run Make commands from the configuration checkout on the authorized
controller. Each issuance, export, backup change and deployment requires its
own review. Stop on any identity or trust mismatch.

## TLS Material

Choose DNS/IP SANs matching the actual client paths. Follow the version
requirements of the installed `platform-tools` release. Target-local exchange
has [additional prerequisites](../pki-exchange-setup.md).

The PKI source of truth lives under:

```text
~/.config/platform-infrastructure/pki/
```

The exported Ansible input files live under:

```text
~/.config/platform-infrastructure/pki/export/ansible/
```

Use exported `fullchain.crt` files for services and `ca/root-ca.crt` for clients that need to trust those services. Do not point Ansible at `services/<name>/certs/tls.crt` unless the service explicitly handles an intermediate chain another way.

Example service names:

| Service | Certificate Consumer | Client Trust Consumers |
|---|---|---|
| `gitlab-example` | Example GitLab CE | Example GitLab runners |
| `registry-example` | Example Zot registry | Example RKE2/containerd |

Provide CA passphrases through short-lived secret-manager files outside the PKI
tree. The following paths are examples; each file must be readable by the
invoking user, mode `0600` or stricter, and contain a first line of at least 16
characters with non-whitespace content:

```text
/run/secrets/platform-pki-root-pass
/run/secrets/platform-pki-intermediate-pass
```

Do not store passphrase files beside the encrypted CA keys. Keeping both in the
same PKI tree causes backups to contain the key and its passphrase together.

For installations created from an older version of this runbook, migrate in
stages. First provision the replacement secret-manager files without removing
the existing files. Confirm that each replacement unlocks its CA key:

```bash
openssl pkey \
  -in ~/.config/platform-infrastructure/pki/root-ca/private/root-ca.key \
  -passin file:/run/secrets/platform-pki-root-pass \
  -noout -check
openssl pkey \
  -in ~/.config/platform-infrastructure/pki/intermediate-ca/private/intermediate-ca.key \
  -passin file:/run/secrets/platform-pki-intermediate-pass \
  -noout -check
```

Only after both checks pass, move the old passphrase files to an owner-only
quarantine outside `pki/`, preserving their original CA-relative locations:

```bash
(
  set -euo pipefail
  umask 077

  legacy_root="$HOME/.config/platform-infrastructure/legacy"
  root_source="$HOME/.config/platform-infrastructure/pki/root-ca/private/root-ca.pass"
  intermediate_source="$HOME/.config/platform-infrastructure/pki/intermediate-ca/private/intermediate-ca.pass"

  [[ -f $root_source && ! -L $root_source ]]
  [[ -f $intermediate_source && ! -L $intermediate_source ]]
  root_identity=$(stat -c '%d:%i' "$root_source")
  intermediate_identity=$(stat -c '%d:%i' "$intermediate_source")
  [[ ! -L $legacy_root ]]
  install -d -m 700 "$legacy_root"
  legacy_dir=$(mktemp -d "$legacy_root/pki-passphrases-$(date +%Y%m%d)-XXXXXX")
  printf 'Migration quarantine: %s\n' "$legacy_dir"
  trap 'status=$?; if (( status != 0 )); then printf "Migration failed; inspect and reconcile %s before retrying.\n" "$legacy_dir" >&2; fi' EXIT
  install -d -m 700 "$legacy_dir/root-ca/private" \
    "$legacy_dir/intermediate-ca/private"

  root_copy="$legacy_dir/root-ca/private/root-ca.pass"
  intermediate_copy="$legacy_dir/intermediate-ca/private/intermediate-ca.pass"
  install -m 600 "$root_source" "$root_copy"
  install -m 600 "$intermediate_source" "$intermediate_copy"
  cmp --silent "$root_source" "$root_copy"
  cmp --silent "$intermediate_source" "$intermediate_copy"
  [[ $(stat -c '%d:%i' "$root_source") == "$root_identity" ]]
  [[ $(stat -c '%d:%i' "$intermediate_source") == "$intermediate_identity" ]]
  rm -- "$root_source" "$intermediate_source"
  trap - EXIT
  printf 'Quarantined passphrases under %s\n' "$legacy_dir"
)
```

Keep the quarantine until CA operations have succeeded with the replacement
secret source and recovery has been proven. Encrypted backups created before
migration may contain both keys and passphrases; retain them as sensitive
recovery material or remove them according to the reviewed backup-retention
policy. Never retain a plain backup containing both.

After replacement-secret CA operations and recovery validation succeed,
explicitly retire the quarantine through the approved secret-disposal process;
do not leave plaintext passphrase copies there indefinitely. Review encrypted
backups and other copies containing the quarantined files under the same
retention decision before declaring the migration complete.

## Issue and Export

Initial PKI setup for a new, separately approved hierarchy only. Skip this
step when using an existing CA:

```bash
platform-pki init
platform-pki root-create \
  --name "Example Platform Root CA" \
  --org "Example Platform" \
  --country "XX" \
  --root-pass-file /run/secrets/platform-pki-root-pass
platform-pki intermediate-create \
  --name "Example Platform Intermediate CA" \
  --org "Example Platform" \
  --country "XX" \
  --root-pass-file /run/secrets/platform-pki-root-pass \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
```

Define and review services in the canonical private source at
`../platform-private/pki/services.yml`:

```yaml
services:
  gitlab-example:
    common_name: gitlab.example.test
    dns:
      - gitlab.example.test
    ips:
      - 192.0.2.51
    days: 397

  registry-example:
    common_name: registry.example.test
    dns:
      - registry.example.test
    ips:
      - 192.0.2.61
    days: 397

```

Install the reviewed snapshot into the protected runtime namespace before
issuing or renewing certificates:

```bash
platform-pki inventory-install \
  --private-repo /absolute/path/to/platform-private
```

Issue and export service certificates:

```bash
platform-pki service-issue gitlab-example \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-issue registry-example \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-verify gitlab-example
platform-pki service-verify registry-example
platform-pki export-ansible --force
```

After issuing or renewing, select only the matching playbooks. Use a fresh
shell for each environment. Review the check for each playbook before any
approved apply. The registry playbook also targets declared registry clients.

```bash
make apply ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make apply ENV=dev PLAYBOOK=playbooks/gitlab-runners.yml
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
```

Run the matching smoke checks. [Registry smoke](../registry.md#smoke-artifacts)
writes retained artifacts and requires separate approval, including after
the renewals below.

```bash
make smoke-gitlab
make smoke-runners ENV=dev
make smoke-registry ENV=dev
```

## PKI Operations

List service certificate expiry:

```bash
platform-pki list-expiry --warn-days 90 --critical-days 30
```

Print one service certificate:

```bash
platform-pki print-cert registry-example
```

Renew a service certificate while reusing the existing service private key:

```bash
platform-pki service-renew registry-example \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-verify registry-example
platform-pki export-ansible --force
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
make smoke-registry ENV=dev
```

Rotate a service private key and certificate when the key may be exposed or a rotation is intentionally scheduled:

```bash
platform-pki service-renew registry-example \
  --rotate-key \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-verify registry-example
platform-pki export-ansible --force
make apply ENV=dev PLAYBOOK=playbooks/registry.yml
make smoke-registry ENV=dev
```

Use the same pattern for GitLab, but include runner trust deployment:

```bash
platform-pki service-renew gitlab-example \
  --intermediate-pass-file /run/secrets/platform-pki-intermediate-pass
platform-pki service-verify gitlab-example
platform-pki export-ansible --force
make apply ENV=homelab PLAYBOOK=playbooks/gitlab.yml
make apply ENV=dev PLAYBOOK=playbooks/gitlab-runners.yml
make smoke-gitlab
make smoke-runners ENV=dev
```

Do not issue or renew replacement OpenBao certificates from this generic flow.
The HA PKI gate requires three node-specific certificates, a shared service DNS
SAN, per-node internal DNS SANs, and reviewed trust distribution before any
service apply.

Back up the PKI state after initial CA creation, after issuing certificates, and after every renewal or key rotation:

```bash
platform-pki backup --age-recipient "$AGE_RECIPIENT"
```

Keep the backup encrypted. The explicit `--allow-plain-backup` override
exposes secret material and requires separate approval and protected storage.

If service IPs or hostnames change, update and review
`../platform-private/pki/services.yml`, install the new snapshot with
`platform-pki inventory-install`, renew the affected certificate, export again,
apply the matching service role, and run the matching smoke check. Root or
intermediate CA rotation is a separate trust-rollover operation and should not
be treated as a normal service certificate renewal.
