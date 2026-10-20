# OpenBao Kubernetes Authentication

The fixed `openbao-kubernetes-configure-plan` and
`openbao-kubernetes-configure` CI routes reconcile one private declaration on an
existing OpenBao 2.6.1 cluster. The role is disabled by default and is not included
in ordinary OpenBao or RKE2 convergence.

The playbook first reuses the guarded three-member SSH-local OpenBao status
workflow. It then delegates Kubernetes access to the lexically first of exactly
three declared RKE2 servers, using that server's existing root-private RKE2
kubeconfig. Only the public `kube-root-ca.crt` value leaves the server.

The operation probes API TLS from every OpenBao member and verifies the public
OpenBao client endpoint and cluster ID from the selected RKE2 server. These are
host-path probes; the consumer's ESO job establishes Pod-path login and sync.

## Private Declaration

Set `openbao_kubernetes_auth_enabled: true` and declare:

```yaml
openbao_kubernetes_namespace: '' # OpenBao root namespace
openbao_kubernetes_auth:
  api_url: https://192.0.2.10:6443
  auth_mount: example-cluster
  kv_mount: kv
  role: database-read
  policy: database-read
  secret_path: example/database/system
  service_account: database-login
  namespace: database
  audience: database
  ca_configmap: openbao-ca
```

Keep the declaration identical on all three OpenBao members and aligned with the
consumer's SecretStore. The target Kubernetes namespace must already exist.
The reviewed `openbao_tls_ca_src`/SHA pair supplies the CA ConfigMap; no certificate
is scraped from an unauthenticated endpoint or combined with source-fetch trust.

## Authorization and Ownership

The existing status token remains read-only. A distinct configuration token is
staged by the dedicated CI component at
`openbao/<environment>/kubernetes-configure.token` under the private controller
config root. The token is read after trust/network/resource preflight, delivered
only to the elected active member through pipelined native SSH/sudo, and cleared
from non-cacheable task results on exit. Root-policy tokens are rejected.

Its policy needs named read/update access to the selected auth mount (including
`sudo`), secrets mount, auth configuration and ACL policy; named read/create/update
access to the role; and `auth/token/lookup-self` read. It does not need KV data,
delete, tune or token-issuance endpoints. Policy provisioning/issuance is an
administrator action outside the pipeline.

The role creates a missing KV-v2/auth mount and reconciles the named config,
read-only single-record policy and role. Existing wrong mount types, external or
unknown plugin versions, and ambiguous reviewer-token state fail before writes.
The pinned built-in plugin exposes `token_reviewer_jwt_set`; explicit empty
reviewer plus `disable_local_ca_jwt=true` selects client-JWT TokenReview. Issuer
and public-key validation settings are preserved during config replacement.

The consumer's login JWT must carry both its OpenBao audience and an accepted
Kubernetes API audience, and the login account must have TokenReview create.
The consumer chart owns that ServiceAccount/RBAC and its SecretStore/ExternalSecret.

Only the named CA ConfigMap is written in Kubernetes. A pre-existing exact public
CA is accepted without adoption; conflicting foreign resources fail. Managed
updates use the current UID/resourceVersion. No namespace creation, Helm release
adoption, credential generation or secret-data access is performed.

## Verification and Failures

Check mode observes live state and predicts changes without API mutations or
target file staging. Apply repeats preflight, reconciles, reads back, then the
launcher requires a real zero-change second apply and read-only post-check.
Each API write rechecks active cluster identity; redirects and unexpected API
errors fail. Writes are not automatically retried. There is no cross-system
rollback; preserve and inspect partial state, then rerun the reviewed operation.

The dedicated component holds the shared mutation lock. Coordinate other OpenBao
writers and out-of-band changes, including during unlocked planning. Token values,
HTTP bodies, kubeconfigs and private keys are excluded from summaries/artifacts.
No package, container, systemd, PKI lifecycle or service restart is required.
