# Bastion Issuer Authentication

**Design recommendation, not the deployed contract.** This concerns the
bastion-to-Kubernetes credential workflow, not VM hardening or OS maintenance.
The existing [operator workflow](k8s-bastion.md) continues to use the Kubernetes
Service proxy until a replacement is explicitly approved and qualified.

## Current Boundary

The host daemon authenticates Unix socket callers using kernel peer credentials
and checks current user policy. Its root-only, short-lived ServiceAccount token
authenticates to the Kubernetes API over verified TLS. RBAC permits calls through
the named issuer Service proxy. The issuer then receives plain HTTP without an
independently authenticated caller; it trusts network admission.

This authenticates the API entry point, not the entire path to the issuer.
NetworkPolicy source CIDRs are not API-server process identities. Policies combine
additively, resident-node traffic has exceptions, and host-network/NAT behavior
depends on the dataplane. A direct backend caller can request a bootstrap token
for any policy-authorized identity. The approver checks that identity and its
groups, but cannot recover the original Unix caller.

Node administrators, issuer workload/Service writers and principals allowed to
exec, debug or port-forward into that Pod remain trusted. Token revocation is
not revocation of a certificate already issued from the token.

## Recommended Boundary

Use a private HTTPS endpoint with standard Kubernetes delegated authentication
and authorization, forwarding only admitted requests to a loopback-only issuer:

```text
Linux user -> Unix socket -> policy-enforcing bastion daemon
  -> HTTPS gateway: Kubernetes TokenReview + fixed SubjectAccessReview
    -> 127.0.0.1 issuer in the same Pod -> Kubernetes API -> bootstrap Secret
      -> user CSR -> policy-checking approver -> native Kubernetes signer
```

The gateway authenticates the daemon's machine ServiceAccount, not each Linux
user. Keep peer-identity checks, current-policy checks, owned-token cleanup,
CSR identity/group validation and native signing unchanged. Request usernames
and forwarded identity headers must not become authentication.

This removes network reachability alone as sufficient authority and encrypts
bootstrap credentials in transit to the gateway. It does not protect against
bastion root, issuer-Pod compromise or a privileged resident node. Loopback is a
Pod trust boundary, not isolation between its containers; port-forward/exec/debug
authority can bypass it and must remain privileged.

`kube-rbac-proxy` is a candidate, not a selected dependency. Tagged upstream
v0.23.1 supports token audiences and fixed resource authorization, but declares
alpha status and best-effort maintenance. Its reviewed authentication cache is
two minutes; allowed authorization results are cached for five minutes. Account
for those bounds during revocation and API outages rather than promising an API
check on every request. Pin, scan and qualify any chosen implementation.

Required properties before adoption:

- A verified private route from the bastion. Do not assume a ClusterIP is
  reachable or expose an unreviewed public endpoint.
- A managed serving certificate with matching DNS SANs, distributed trust,
  renewal and CA-rollover ownership. The API CA is not automatically an
  application-serving CA.
- Short-lived, dedicated-audience daemon tokens with atomic refresh. They are
  separate from credentials used to call the Kubernetes API; retain no admin or
  plaintext fallback.
- Fixed, narrowly scoped RBAC authorization for the daemon ServiceAccount.
  Request-controlled usernames, paths or headers must not select broader rights.
- Only the HTTPS listener exposed through the Service and Pod network. Bind the
  issuer itself to loopback; removing its Service port alone is insufficient.
- Gateway TokenReview/SubjectAccessReview permissions and rotating API credentials.
  Same-Pod containers ordinarily share one ServiceAccount: document its combined
  Secret and review privileges rather than claiming independent identities.
- Health/readiness probes that do not bypass authentication on issue/revoke or
  require restoring network exposure of the issuer. Keep NetworkPolicy as
  defense in depth.
- Negative tests for missing, expired, wrong-audience and unauthorized tokens;
  wrong CA/hostname; direct Pod-IP access; and API/authentication failures. Include
  actual issuance, guarded revocation, rotation and unchanged user workflows.

The current Service proxy cannot transparently carry this token to the gateway:
Kubernetes removes authentication headers after authenticating the API request.
Do not introduce an ad hoc forwarded-token header to conceal the transport change.
Update runtime, issuer contract, chart, credential refresh and deployment checks
together after approval. Returning to the old unauthenticated backend is an
explicit security downgrade, not an automatic recovery action.

## Alternatives

| Design | Assessment |
| --- | --- |
| Retain Service proxy plus NetworkPolicy | Lowest change cost, but direct backend reachability remains sufficient authority. Retain only with explicit trust assumptions; stricter CIDR validation does not close this gap. |
| Kubernetes aggregated API server | Prefer if the bastion must use only the Kubernetes API endpoint. Standard front-proxy TLS and delegated authorization avoid a new external route, but require APIService/discovery, serving certificates and requestheader-trust integration. Not a wrapper around the existing HTTP Service. |
| Daemon directly manages bootstrap Secrets | Removes the issuer listener, but moves general bootstrap-Secret operations onto the bastion machine credential. Ordinary RBAC cannot constrain Secret creation to a name prefix, type or TTL. Not recommended merely to eliminate the gateway. |

For this workflow, authenticated HTTPS is the preferred direction **if private
reachability and certificate ownership can be established**. Otherwise evaluate
aggregation before selecting an endpoint. Neither design change is authorized by
the existing issuer contract, which deliberately excludes separate issuer JWT or
client-certificate requirements; approval must explicitly revise that contract.

## Sources

- [Kubernetes NetworkPolicy semantics and limitations](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Kubernetes v1.35.5 authentication-header removal](https://github.com/kubernetes/kubernetes/blob/v1.35.5/staging/src/k8s.io/apiserver/pkg/endpoints/filters/authentication.go)
- [kube-rbac-proxy v0.23.1 capabilities and maintenance status](https://github.com/kube-rbac-proxy/kube-rbac-proxy/blob/v0.23.1/README.md)
- [Fixed resource authorization example](https://github.com/kube-rbac-proxy/kube-rbac-proxy/tree/v0.23.1/examples/resource-attributes)
- [Authentication cache](https://github.com/kube-rbac-proxy/kube-rbac-proxy/blob/v0.23.1/pkg/authn/delegating.go) and [authorization cache](https://github.com/kube-rbac-proxy/kube-rbac-proxy/blob/v0.23.1/pkg/authz/auth.go)
- [Kubernetes aggregation authentication](https://kubernetes.io/docs/tasks/extend-kubernetes/configure-aggregation-layer/)
