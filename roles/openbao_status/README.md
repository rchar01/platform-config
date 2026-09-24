# openbao_status

Performs a strict, read-only status check of the approved three-node OpenBao
`2.6.1` Integrated Storage cluster. The role runs from one selected OpenBao
inventory host and, by default, delegates every API and source-file operation to
the Ansible controller. Bootstrap completion has the explicit SSH-local exception
below; ordinary status, smoke, edge and rolling consumers stay on the controller path.

The role:

- verifies each direct node through certificate-validated TLS;
- requires one initialized, unsealed active node and two initialized, unsealed
  standbys in the same cluster;
- reads a dedicated status token only from an outside-Git controller file; the
  documented operational lifecycle installs it with `0600` permissions;
- sends that token only as `X-Vault-Token` to the active node, never follows
  redirects, and suppresses token-bearing task output;
- requires exactly the expected three unique Raft voters, expected cluster
  addresses, one leader, and agreement between the API active node and Raft
  leader;
- requires exactly the two approved durable file audit devices; and
- repeats the strict Raft observation to reject changing membership, leadership,
  or configuration index.

The token needs only this policy:

```hcl
path "sys/storage/raft/configuration" {
  capabilities = ["read"]
}

path "sys/audit" {
  capabilities = ["read", "sudo"]
}
```

Set `openbao_status_token_src` in private inventory to an absolute controller
path. Never store the token in this repository. The default controller path does
not deliver the token through SSH or install it on an OpenBao node.
This role does not initialize, unseal, restart, reconfigure, or write OpenBao.

The dev runbook uses a manually rotated, non-renewable orphan service token and
stores it at
`~/.config/platform-infrastructure/config/openbao/dev/status.token`. Token
expiry does not affect OpenBao availability; it blocks this status gate until
an administrator issues and installs a replacement. This role consumes the
token but does not issue, renew, rotate, or revoke it.

## SSH-Local Bootstrap Completion

For a deployment whose external controller may use SSH but cannot connect to
OpenBao's direct HTTPS API, explicitly set this strict boolean in private
inventory for all three hosts:

```yaml
openbao_bootstrap_status_via_ssh: true
```

It defaults to `false`. Only `openbao-bootstrap-complete.yml` selects the fixed
`bootstrap_complete_ssh.yml` entry at its pre- and post-persistence checkpoints.
The ordinary `main.yml` entry always selects controller status, even when this
bootstrap opt-in exists in inventory. This is not a general transport selector
or a fallback after controller failure.

The SSH entry requires the complete canonical cohort under linear execution,
explicit completion readiness, unchanged approved pending observations and each
host's matching marker signature. Every API request executes through native SSH
and root/sudo on the corresponding node, using canonical DNS, strict TLS, no
proxy and no redirects. Each installed `/etc/openbao/tls/ca.crt` must be a
root-owned, single-link, nonsymlink `0644` regular file matching the current
controller CA digest, private pin and that host's approved pending observation.
CA checks precede health and are repeated on the active host before authenticated
Raft/audit reads; no trust files are copied or repaired. Unlike the legacy
controller completion's existing partial-marker recovery, this entry requires
all three pending signatures; missing evidence needs reviewed recovery.

All three strict health results must pass before the controller reads the token.
Only the elected active node receives the limited token transiently over SSH for
the existing Raft and audit checks. This explicitly changes credential custody
for this opted-in ceremony: the token enters target process memory. No token
file, helper, command-line token or environment token is installed on the target.
Authenticated tasks are synchronous, `no_log`, force native SSH pipelining and
reject `ANSIBLE_KEEP_REMOTE_FILES`/the corresponding Ansible retention setting.
Task facts are non-cacheable and sensitive references are cleared on success or
failure; this is not secure erasure of process memory. Live SSH, sudo, TLS and
retention behavior still require qualification on the actual controller and hosts.

The same validators retain exact cluster identity, one active/two standbys,
three Raft voters, stable leader/index and both audit devices. Check mode runs
the read-only status path without persistent activation. Certificate helpers,
readiness receipt sources and target artifacts are not changed by this route.
Kubernetes-to-frontend client acceptance and HAProxy/VIP activation remain separate;
their existing controller-side checks are not migrated by this bootstrap option.
