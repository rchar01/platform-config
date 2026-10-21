# RKE2 Configuration

See the [repository workflow](../../README.md) for inventory and deployment.

## Externally Managed Kong

`platform_ingress_controller: none` keeps bundled Traefik and platform-managed
Kong disabled. Optional `rke2_external_kong: {}` is empty by default. An explicit
cohort-equal declaration admits an independently managed Kong installation during
ordinary convergence and its smoke checks:

```yaml
platform_ingress_controller: none
rke2_external_kong:
  class: kong
  controller: ingress-controllers.konghq.com/kong
  prerequisites_release: gateway-prerequisites
  prerequisites_namespace: platform-system
  release: gateway
  namespace: applications
```

All six fields are required. Names are literal DNS labels: release names are at
most 53 characters; namespaces and class at most 63. The two release owners must
be distinct. The class must be non-default, match the exact controller/spec and
belong to the prerequisite Helm release. Controller resources must belong to the
application Helm release; Pods and ReplicaSets require an observed controller
owner chain with matching UIDs. Helm release annotations, instance/managed-by
labels and namespaces must agree. Names or labels alone do not authorize admission.

Retained Traefik, native AddOn/HelmChart ownership and undeclared Kong still block
convergence. The declaration does not install, adopt, delete or qualify readiness
of external resources. Removing it requires external resources to be absent again.

The shared API-only absence entry is strict unless an ordinary caller explicitly
admits the declaration. Migration/recovery helpers and Cilium preflight retain
strict ingress-absence semantics; the declaration is not a migration exception.
