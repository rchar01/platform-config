# RKE2 Worker Diagnostic Tools

[RKE2 operations](../../rke2-operations.md) · [Operation catalog](../../operations/README.md#rke2)

Use the isolated `rke2-worker-diagnostic-tools` GitLab operation to temporarily
install `tcpdump` or `traceroute` on **all** RKE2 workers. The playbook manages
packages and ownership records. It never runs the tools, grants operators
capture access, calls the Kubernetes API or restarts RKE2. Normal RPM scriptlets
still run. Ordinary bootstrap, convergence and `site.yml` ignore this input.

1. In private `group_vars/rke2_agents.yml`, request the tools you need:

   ```yaml
   rke2_worker_diagnostic_packages:
     tcpdump: present
   ```

2. Select the operation on the reviewed private revision. Check every worker's
   `install`, `remove`, `preserved` and `packages` entries in the plan log.
   `packages` includes the versions of newly required dependencies. Review
   the complete set before approving the manual apply.
3. When diagnostics finish, change `tcpdump` to `absent` on a new reviewed
   revision. Run the same plan and manual apply again. Check the per-worker
   results, including any `preserved` entries. There is no expiry timer.

| Inventory intent | Result on each worker |
| --- | --- |
| Omitted tool or empty map (default) | Leave it alone, including any ownership record. |
| `present` | Install if missing. Preserve existing installations without upgrading them or taking ownership. |
| `absent` | Remove only an installation still matching this operation's receipt. Preserve an unowned copy even if it is installed. |

Use one identical map across the workers. The operation rejects other package
names or states, overlap with `platform_base_packages`, ambiguous baseline
specifications, and workers without the `rke2-agent` RPM or with `rke2-server`
installed. It requires disjoint nonempty server and agent groups whose union
matches `rke2_cluster`, Rocky membership for all agents, and exact worker-only
SSH identity maps. Both connectivity and play execution target `rke2_agents`.

## Diagnostic Package Sources

By default the job uses each worker's configured repositories, including
reviewed internal HTTPS snapshots. Leave `rke2_worker_diagnostic_use_rocky_vault`
unset or `false` for that behavior. A repository failure stops the job without
switching sources.

For workers pinned to the retired Rocky 10.2 x86_64 public mirrorlists, a
reviewed exception can select the [Rocky Linux Vault](https://docs.rockylinux.org/10/teams/rel_eng/repo/#vault)
in private `group_vars/rke2_agents.yml`:

```yaml
rke2_worker_diagnostic_use_rocky_vault: true
```

Use the same boolean on every worker. The helper first verifies that DNF's
effective `releasever` is `10.2` and checks the standard BaseOS, AppStream and
extras mirrorlists and local Rocky 10 signing-key configuration. A snapshot,
extra enabled repository or different release fails this check.

When a package change is needed, the helper rechecks those sources after
plugin configuration, then sets the three HTTPS base URLs under
`https://dl.rockylinux.org/vault/rocky/10.2/` in memory before loading metadata.
It checks the selected sources again before and after the load. The workers
need direct access to the archive. DNF files, `releasever` and ordinary package
operations stay unchanged.

Archived RPMs receive no new security fixes. Keep the exception through the
reviewed removal, which also needs metadata. Remove the setting after cleanup
or when the workers have a working, reviewed repository policy.

## HTTP Mirrors for Development

HTTPS is the default and is recommended for production. An isolated development
environment can use an existing internal HTTP mirror for worker diagnostics.
HTTP exposes requests and allows metadata substitution or replay, including
selection of older signed RPMs. Restrict network access to the approved workers
and paths, verify mirror contents and RPM trust independently, and keep all
other TLS checks enabled.

Enable the [Rocky repository policy](../../../roles/rocky_repository_policy/README.md)
with `rocky_repository_policy_allow_http: true` only for the intended scope.
Worker diagnostics also require an independent, identical approval on every
worker. Keep Vault off. For example, in private `group_vars/rke2_agents.yml`:

```yaml
rke2_worker_diagnostic_http_mirror:
  environment: dev
  non_production: true
  releasever: "10.2"
  workers:
    worker-a: "192.0.2.21:22"
    worker-b: "192.0.2.22:22"
  baseurls:
    os: http://10.0.0.10/snapshots/10.2/base/
    apps: http://10.0.0.10/content/apps/
```

Replace the example with reviewed literals. `environment` must match both
`platform_environment` and the CI inventory environment. The boolean
`non_production: true` is mandatory. Names containing `prod` or `production`
as a hyphen-separated word are rejected. The name alone never authorizes HTTP.
Match `releasever` to the configured Rocky 10 release. In `workers`, map every
agent's inventory name to its literal `ansible_host:ansible_port`, using the
inventory name and port 22 for omitted fields. In `baseurls`, list every
enabled repository ID and its sole configured base URL. Keep these approvals
independent of the values they check so drift requires review.

The HTTP option supports Rocky 10 x86_64 with one private IPv4 mirror on port
80. Use distinct directory URLs ending in `/`, without credentials, queries
or path traversal. Require `gpgcheck: true`, the local `RPM-GPG-KEY-Rocky-10`
and an existing `repo_gpgcheck: false` policy. Do not disable metadata
signatures to use this option. Mixed origins, mirrorlists, metalinks, proxies,
custom headers, delta RPMs, alternate package origins and redirects are rejected.
Remove `rke2_worker_diagnostic_http_mirror` to withdraw approval. For HTTPS,
also disable `rocky_repository_policy_allow_http` and review the new sources.

For changes, direct HTTP GETs populate a fresh private DNF cache. The helper
checks the repository index, relative paths, sizes and SHA-256/SHA-512 checksums
and uses DNF's `fill_sack_from_repos_in_cache` to resolve the transaction without
following redirects. The index is limited to 1 MiB and 64 entries, with up to
512 MiB of metadata per repository, 2 GiB across all indexes and metadata,
and 256 MiB per file. All metadata and RPM downloads in one worker helper
invocation share a ten-minute deadline with a 30-second socket timeout.
Allow temporary space under `/var/tmp`.

Apply verifies signatures against the system RPM trust database. Review all
trusted keys: the configured key path alone does not pin the signer. Each RPM's
signed name, epoch, version, release and architecture must match the preview.
Before writing a pending record, the helper repeats the solve using only the
installed system and verified local RPMs. A dependency added solely by unsigned
metadata fails this check. No repository files or release selections change.

## Package and Recovery Checks

Workers need Rocky 10, Python bindings for DNF 4 and RPM, native DNF history,
plugins, and a reviewed [repository policy](../../../roles/rocky_repository_policy/README.md)
with HTTPS origins (except for the approved HTTP mirror above), local GPG key references
and package signature checks.
Provision trusted keys in advance. Each worker runs the shared repository
validator in memory, even when its packages already match. Only workers with
changes load fresh metadata and resolve dependencies. They recheck sources
after plugin configuration and again after loading metadata. During a preview,
DNF resolves dependencies using private cache, log and persistence directories.
Check mode writes no RPMs or receipts. A successful plan leaves package
downloads, signatures and scriptlets untested.

If a preview or transaction fails, look for `[stage=…]` in the job log.
The controller checks the command status before decoding a plan. It reports
only fixed failure stages and keeps native diagnostics and repository data
private. Keep debug tracing off.

| Stage | What to check |
| --- | --- |
| `input`, `rpm-state`, `receipts` | Inventory selection, worker RPM identities and protected ownership records. |
| `policy`, `configuration`, `plugins`, `sources`, `post-metadata-sources` | Reviewed validator, DNF options, plugin configuration and effective sources before and after metadata loading. |
| `repository-metadata` | Check the release lifecycle, mirror availability, DNS and TLS from the worker network. Verify `repodata/repomd.xml` and its referenced files. HTTP mirror checks reject redirects, unsafe locations, oversized downloads, timeouts and checksum mismatches. |
| `metadata`, `resolve`, `projection` | Other metadata loading failures, dependency resolution, transaction scope and agreement with the preview. |
| `download`, `signature`, `pre-transaction` | Payload access, checksums, trusted signing keys and the final policy and state checks. |
| `transaction`, `verification`, `cleanup` | Review native history, installed identities and retained state before considering another run. |
| `execution`, `invalid-result` | Missing or unrecognized command evidence, or invalid success output. Review the pinned helper and controller together. |

Review source changes separately. The operation never substitutes a different
release or archive when a repository is unavailable. Removal also loads fresh
metadata when a receipt authorizes a transaction.

Apply repeats the check and previews every worker. One worker may load metadata
while another is still checking its sources. No transaction starts until every
preview passes. Each worker then rechecks its RPM identities and receipts.
Only workers with changes resolve dependencies again. The resulting package
plan must match that worker's preview exactly.
The earlier GitLab plan is advisory: repository contents may change between jobs.
DNF runs with weak dependency installation and automatic dependency removal
disabled. The helper rejects replacements, unrelated erasures and unreviewed
sources. It checks downloaded payloads and signatures, completed DNF history
items and fresh RPM database identities. Newly installed dependencies remain
after cleanup. Each play phase needs a successful final assertion on every
worker. The second real apply and final check must both report zero changes.

Keep package managers, backups/restores and other lifecycle operations idle
during these jobs. Workers can complete independently; there is no cluster
rollback. The root-only directory
`/var/lib/platform-config/rke2-worker-diagnostic-tools` holds one `0600`
receipt per managed tool. It records the installed RPM version, architecture,
installation transaction and time, and database instance. Unexpected files,
unsafe metadata, mismatched identities or a retained `pending` marker stop
further package management. After a failure, first rule out an active writer,
then compare each host's protected records, DNF history and current RPM
identities. Preserve the evidence for reviewed recovery. Never assume a
failed job made no changes or delete a marker simply to retry.
