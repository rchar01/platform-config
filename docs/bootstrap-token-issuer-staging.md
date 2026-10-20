# Bootstrap Token Issuer Staging Validation

This is the release-validation reference for
`playbooks/bootstrap-token-issuer-staging.yml`. For installation and daily user
operations, follow the [Kubernetes Bastion operator guide](k8s-bastion.md).
Staging uses a Helm release; ordinary native bastion convergence uses
Ansible-owned resources without a Helm release. Do not target the ordinary
deployment as a staging release or assume that either workflow adopts the other.

## Modes and Inputs

The playbook is an operator-triggered release gate, excluded from `site.yml`.
It runs on exactly one `k8s_bastion` host and has three explicit modes:

- `preflight` verifies identifiable workflow and exact source, public image and
  OCI chart provenance, private values rendering, cluster version, API access,
  existing release rollback state, and ServiceAccount/RBAC readiness. It does
  not invoke Helm mutation and may run from a dirty workflow checkout for review.
- `rollback_rehearsal` deploys the candidate, verifies rollout, running digest,
  and runtime commit, then injects a controlled failure. It restores the
  captured Helm revision and digest or uninstalls a first installation. The
  play returns failure after writing rejected-run evidence; this is expected.
- `validate` deploys and leaves the candidate only after all upstream staging
  assertions and cleanup checks pass. A post-mutation failure enters explicit
  rollback.

Both mutating modes require a clean committed `platform-config` checkout so the
recorded workflow revision identifies the code that changed staging.

Private inventory must supply the exact source repository, tag and commit;
public image reference, digest and revision label; public chart reference and
digest; release manifest URL and version; expected Kubernetes minor; namespace
and release name; kubeconfig path and context; private values source; and an
immutable negative-test image containing `sh`, `getent`, and `curl`.

Candidate values supply the environment's bootstrap API URL, cluster name,
NetworkPolicy CIDRs, and selected ServiceAccount/RBAC ownership model. CNIs that
enforce Service traffic after destination translation may also require a private
supplemental NetworkPolicy allowing only the API endpoint CIDRs and port. Set
`bootstrap_token_issuer_staging_supplemental_network_policy_src` and
`bootstrap_token_issuer_staging_supplemental_network_policy_name`; rollback
restores a previous policy or deletes a first-install policy.

The fixed public v0.3.1 inputs are:

```yaml
bootstrap_token_issuer_staging_source_repo: https://codeberg.org/rch/bootstrap-token-issuer.git
bootstrap_token_issuer_staging_source_tag: v0.3.1
bootstrap_token_issuer_staging_source_commit: 4d5dc06fe485a5e33fceb49d1a195dac30ff4bb8
bootstrap_token_issuer_staging_version: 0.3.1
bootstrap_token_issuer_staging_image_ref: codeberg.org/rch/bootstrap-token-issuer:0.3.1
bootstrap_token_issuer_staging_image_digest: sha256:54d261dd1c9534c496ef30c5b9d4e4e45cc7385ef1343a8230df65db921a1c9e
bootstrap_token_issuer_staging_image_revision: 4d5dc06fe485a5e33fceb49d1a195dac30ff4bb8
bootstrap_token_issuer_staging_chart_ref: codeberg.org/rch/charts/bootstrap-token-issuer:0.3.1
bootstrap_token_issuer_staging_chart_digest: sha256:767c9ad9ef1e8ca58fa98f92f7f0890860778f4f72d43162eefaaa5e8ad41980
bootstrap_token_issuer_staging_chart_source_commit: 4d5dc06fe485a5e33fceb49d1a195dac30ff4bb8
bootstrap_token_issuer_staging_release_manifest_url: https://codeberg.org/rch/bootstrap-token-issuer/releases/download/v0.3.1/release-manifest.json
```

The workflow pins the tagged evidence schema checksum to
`e8c4d616d147c4cb6ca0b5acbb235ee207fe3732c1a3dae5453db15307df222e`.
The release manifest must report chart archive SHA-256
`eeeb71042de519387c5e992b261b6b0842f463ef2cedfa71b3b950ebc10c1028`.

Private inventory supplies
`bootstrap_token_issuer_staging_environment_label`,
`bootstrap_token_issuer_staging_expected_kubernetes_minor`,
`bootstrap_token_issuer_staging_namespace`,
`bootstrap_token_issuer_staging_release_name`,
`bootstrap_token_issuer_staging_admin_kubeconfig`,
`bootstrap_token_issuer_staging_kube_context`,
`bootstrap_token_issuer_staging_private_values_src`, and, for mutating modes,
`bootstrap_token_issuer_staging_negative_test_image`.

Match the bastion's `kubectl` version to the selected Kubernetes test lane.
Override `k8s_bastion_kubectl_version` and `k8s_bastion_kubectl_checksum` together;
the public role's older default is not the selection for a Kubernetes 1.35 lane.

Keep admin kubeconfigs outside Git and real values in `platform-private`.
The role uses a mode-0700 remote temporary directory and suppresses tasks that
can expose private values or credentials. Public release identities above are
immutable artifact inputs, not environment configuration.

## Run the Release Gate

The environment and host below are fictional. Run from `platform-config` with
the reviewed private staging selection. Start with non-mutating preflight:

```bash
make deploy-bootstrap-token-issuer-staging \
  ENV=example LIMIT=bastion-staging-example STAGING_MODE=preflight
```

After separate authorization for cluster mutation, rehearse rollback and then
run the accepting validation:

```bash
make deploy-bootstrap-token-issuer-staging \
  ENV=example LIMIT=bastion-staging-example STAGING_MODE=rollback_rehearsal

make deploy-bootstrap-token-issuer-staging \
  ENV=example LIMIT=bastion-staging-example STAGING_MODE=validate
```

## Rollback and Results

Before Helm runs, the role captures release presence, Helm revision, rendered
resources, running image digest, and the bootstrap-token Secret set. Cleanup
removes only the exact credential, CSR, Pod namespace, and temporary files
created by the run. Existing releases use `helm rollback` and verify both rollout
health and the restored image digest. First installs use `helm uninstall` and
verify that the release and every resource in the rendered candidate manifest
are absent. Shared ServiceAccounts and RBAC omitted from the candidate are
preserved.

Redacted JSON results default to
`.artifacts/bootstrap-token-issuer-staging-result.json`, an ignored local path.
The role validates them with the checksum-pinned schema and confirms the exact
acquired source commit contains that schema. Keep environment-specific results
and execution notes in the private planning/evidence workspace, outside public
Git. A successful `preflight` is non-accepting because runtime assertions are
`not_run`; only `validate` can produce an accepting `pass` result.
