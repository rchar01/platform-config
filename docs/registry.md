# Registry

The dev registry is a Zot OCI registry deployed by `zot_registry` on hosts in the `registry` group. Registry client smoke tooling is installed by `registry_client_tools` on hosts in the `registry_clients` group.

## Host-Local PKI Development

Choose the [fixed CI workflow](registry-operations.md) for initial filesystem
issuance, or the [operator workflow](registry-host-local-pki-workflow.md) for
`issue` or `renew` on one literal host. Both keep the leaf key on the registry.
For a fresh issue, leave `zot_registry_tls_cert_src` and `zot_registry_tls_key_src`
empty; staging leaves Zot stopped and masked. Never mix controller exports with
target-owned state. Follow [PKI exchange setup](pki-exchange-setup.md) for
trust, transport, offline authorization and custody before requesting a leaf.

For GitLab transport, pre-provision the token at the configured target path. It
must be a `root:root` regular non-symlink with link count 1, mode `0600`, and
size from 1 through 4096 bytes. Ansible validates only token metadata under
`no_log` and never reads token bytes into variables, facts, output, argv, or the
environment.

Activation derives package coordinates from authenticated target state,
recovers a journal before transport when needed, authenticates the response
before mutation, activates and validates Zot locally, and rolls back on failure.
It succeeds only with final `status=complete` and `required_action=none`.

Keep transport off the controller and Runner. Pre-provision SSH/SFTP access
separately. There is no operator coordinate override, evidence package or
helper-hash migration. Retain rejected state for separately authorized recovery.

GitLab CE `18.11.3-ce.0` live token and Generic Package behavior requires
environment-specific qualification. Retain dated private evidence for the exact
version and project, recording token identity without token bytes. Historical
qualification does not prove current token validity. Filesystem exchange does
not use GitLab package transport.

`make smoke-registry ENV=dev` remains a separate external check. It does not
participate in activation rollback.

## Registry Client Tools

`registry_client_tools` installs tools needed by optional registry smoke tests. It is wired into `playbooks/registry.yml` and currently installs:

- Helm `v4.2.2` to `/usr/local/bin/helm` from `get.helm.sh` with a pinned SHA-256 checksum.

It does not install Podman. Hosts that run image smoke tests must get Podman from the existing `podman_host` role, usually by also being in `container_hosts`.

## Smoke Tests

**This writes retained artifacts.** After activation and client enrollment,
review the registry origin and all clients before approving the check:

```bash
make smoke-registry ENV=dev
```

The smoke playbook checks the service and three client paths.

| Test | Enabled By | Requires | What It Verifies |
|---|---|---|---|
| Zot service/API/firewall/UI | Registry host vars | `systemctl`, `firewall-offline-cmd`, Python Ansible modules | Zot is active, `/v2/` responds, permanent firewalld rules match the requested settings, and the UI root serves HTML when enabled. |
| Raw OCI API push/pull | Always on `registry_clients` | Python Ansible modules only | Zot accepts a minimal OCI config blob and manifest over the Distribution API. Set smoke credentials when registry auth is enabled. |
| Podman image push/pull/run | `zot_registry_smoke_image_enabled: true` | Podman on `registry_clients` | A real `hello-world` image can be pulled, retagged, pushed to Zot, pulled back, and run. |
| Helm OCI chart push/pull | `zot_registry_smoke_helm_enabled: true` | Helm from `registry_client_tools` | A temporary Helm chart can be packaged, pushed as an OCI artifact, and pulled back. |

## Smoke Artifacts

The smoke tests intentionally leave separate artifacts in Zot so each client path is visible and debuggable.

| Repository/Artifact | Test | Type | Meaning |
|---|---|---|---|
| `platform-smoke/empty:ansible-smoke` | Raw OCI API push/pull | Minimal OCI manifest | Verifies Zot Distribution API behavior without Podman, Helm, ORAS, or Skopeo. |
| `platform-smoke/hello-world:podman-smoke` | Podman image push/pull/run | Runnable container image | Verifies normal container image client behavior. |
| `platform-smoke/charts/platform-smoke-chart:0.1.0` | Helm OCI chart push/pull | Helm chart OCI artifact | Verifies Helm chart storage via OCI. |

The Helm chart appears in the Zot UI alongside images because Zot stores Helm charts as OCI artifacts. It is not a runnable container image.

## Enabling Optional Tool Tests

Enable optional image and Helm checks in private inventory vars for `registry_clients`:

```yaml
zot_registry_smoke_base_url: "{{ platform_registry_url }}"
registry_ca_trust_source: /absolute/reviewed/registry-ca.pem
registry_ca_trust_sha256: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
zot_registry_smoke_validate_certs: true
zot_registry_smoke_image_enabled: true
zot_registry_smoke_helm_enabled: true
zot_registry_smoke_username: registry-smoke
zot_registry_smoke_password: >-
  {{ lookup('ansible.builtin.file', lookup('ansible.builtin.env', 'PLATFORM_INFRASTRUCTURE_CONFIG_DIR')
     ~ '/registry/dev/smoke.password', lstrip=false, rstrip=false) }}
```

`registry_ca_trust` installs the reviewed CA on registry and registry-client
hosts. Keep `zot_registry_smoke_validate_certs: true` so URI, Podman, and Helm
smoke checks use normal system trust without insecure flags. Fixed smoke operations
require one canonical HTTPS origin on the registry and every client. Raw OCI
credentials are never forwarded to a different upload origin, and redirects are
disabled on credential-bearing requests.

Set both `zot_registry_smoke_username` and `zot_registry_smoke_password`, or
neither. Use a dedicated account with access to the smoke repositories. Make
the credentials available to the registry host and the selected clients.
Authenticated registries require both values for raw OCI API, Podman,
and Helm smoke checks. Podman and Helm use separate temporary authentication homes
that are removed after success or failure. Store the exact password bytes
outside Git. Use the reviewed controller path; a trailing newline becomes
part of the password.

## UI And Network Access

Enable the Zot UI with:

```yaml
zot_registry_ui_enabled: true
```

The UI is served on the same HTTPS listener as the registry API. Enabling the UI also enables Zot's required `search` extension.

Declare source-scoped firewalld rich rules for registry and UI access:

```yaml
zot_registry_firewalld_allowed_sources:
  - 192.0.2.0/24
```

With `zot_registry_firewalld_manage: true` and a nonempty allowlist, the
[role](../roles/zot_registry/tasks/main.yml) closes the broad port and adds
rules for the requested CIDRs. Review existing rules too: removing an entry
from this list does not remove a previously installed rich rule.

**The default firewalld baseline is stopped and disabled.** Permanent rules
then provide no runtime protection. Verify isolation before starting Zot.
Use `make smoke-firewalld ENV=dev` to check the selected baseline and follow
[firewalld enablement](firewalld.md) for a separately approved transition.

## Security Model

The role accepts htpasswd authentication, a managed nonempty allowlist or
an explicit development-only anonymous override. Passing this input check
does not establish who can reach the listener. Verify both permitted and
denied client paths, authentication and repository permissions separately.

| Area | Example or check | Production Recommendation |
|---|---|---|
| TLS | Enabled with platform PKI service certificate. | Enabled with a CA trusted by all users, CI hosts, and Kubernetes nodes. |
| Server certificate validation | Clients verify Zot against the reviewed registry CA. | Install the registry CA on every client. Never disable verification. |
| Authentication | Dedicated smoke identity when enabled. | Require authentication and protect the credential store. |
| Authorization | Example policy grants a registry admin full access. | Use least-privilege repository policies for humans, CI, and admins. |
| Image signing | Not configured. | Sign release images and enforce signed-only deployment with registry trust and Kubernetes admission policy. |
| Network access | Verify the actual runtime firewall and routing. | Keep firewall, VPN, or site routing restrictions in addition to registry auth. |
| Kubernetes pulls | Verify registry trust on each RKE2 node. | Add node-level registry auth, `imagePullSecrets`, or both when the registry requires login. |
| Test artifacts | Stored under `platform-smoke/*`. | Keep smoke artifacts separate from real app repositories. |

Use DNS names for production image references, not raw IP addresses. For example, use `registry.example.com/platform/app:v1.0.0` rather than `192.0.2.10/platform/app:v1.0.0`.

## Registry Authentication

Zot can use an `htpasswd` file for username/password authentication. The file contains usernames and bcrypt-hashed passwords and must live outside Git.

The role already has auth inputs:

```yaml
zot_registry_auth_enabled: true
zot_registry_auth_htpasswd_src: /outside-git/path/htpasswd
```

Use an interactive password prompt when creating bcrypt entries. Never put
the password in command arguments or shell history. Keep the htpasswd file
in the protected outside-Git store. The `zot_registry_allow_insecure_anonymous_access`
override requires separate approval for an isolated development environment.
Never use it on a shared, routed, production or CI-facing registry.

Authentication only proves who the caller is. Authorization is separate.

Zot `accessControl` defines what authenticated users can do. A production policy should define who can `read`, `create`, `update`, or `delete` each repository path. For example:

```yaml
zot_registry_extra_config:
  http:
    accessControl:
      repositories:
        "platform-smoke/**":
          policies:
            - users:
                - registry-smoke
              actions:
                - read
                - create
                - update
        "platform/**":
          policies:
            - users:
                - ci-builder
              actions:
                - read
                - create
                - update
            - users:
                - developer
              actions:
                - read
      adminPolicy:
        users:
          - registry-admin
        actions:
          - read
          - create
          - update
          - delete
```

If this becomes a standard production requirement, prefer adding first-class role variables for access control rather than relying only on `zot_registry_extra_config`.

## Kubernetes Pull Credentials

When registry authentication is enabled, Kubernetes needs credentials to pull private images.

Two common approaches are available:

| Approach | Scope | Use Case |
|---|---|---|
| RKE2/containerd registry auth | Node-level | Platform-wide registry credentials that apply to image pulls on every configured node. |
| Kubernetes `imagePullSecrets` | Namespace or ServiceAccount | Per-application or per-namespace registry credentials. |

`imagePullSecrets` are Kubernetes Secrets containing Docker/Podman-style registry credentials. Pods reference them directly or inherit them from a ServiceAccount.

Example pod-level shape:

```yaml
imagePullSecrets:
  - name: registry-pull
```

The [client smoke checks](#smoke-tests) can exercise authenticated Podman
and Helm pushes and pulls. Separately verify that anonymous access to private
repositories fails and that Kubernetes can pull an authenticated test image
through the chosen credential path.

## Image Signing And Signed-Only Enforcement

Image signing and signed-only enforcement are separate controls.

Signing proves who produced an image and whether the image digest matches what was signed. Enforcement decides where unsigned or untrusted images are rejected.

Recommended production model:

- CI builds images and pushes them to Zot.
- CI signs immutable image digests with Cosign or Notation.
- Signatures are stored as OCI artifacts in the registry.
- Workloads reference immutable digests or versioned tags, not `latest`.
- Kubernetes admission policy rejects images without a valid signature from trusted identities or keys.

Zot supports a `trust` extension for verifying uploaded image signatures with Cosign and/or Notation. A production Zot config can enable this through `zot_registry_extra_config` or a future first-class role variable:

```yaml
zot_registry_extra_config:
  extensions:
    trust:
      enable: true
      cosign: true
      notation: true
```

Zot trust requires the corresponding public keys or certificates to be available to Zot. Store key material and certificate bundles outside public Git. Document the key ownership and rotation process before enforcing this in production.

Registry-side trust is useful, but do not rely on it as the only signed-only control for Kubernetes. It protects registry contents and upload policy, but Kubernetes still needs an enforcement point before a Pod is admitted or run.

Common Kubernetes enforcement options include:

| Option | Where It Enforces | Notes |
|---|---|---|
| Kyverno `verifyImages` | Kubernetes admission | Practical policy engine for requiring Cosign signatures per registry, namespace, or image pattern. |
| Sigstore Policy Controller | Kubernetes admission | Sigstore-focused admission control for Cosign/keyless policies. |
| Gatekeeper or custom admission webhook | Kubernetes admission | Flexible, but signature verification usually requires additional integration. |
| Node/runtime policy | Container runtime or node | Stronger runtime boundary, but more platform-specific and not currently configured here. |

For this platform, the likely hardening sequence is:

1. Add CI signing for platform images, starting with `platform/bootstrap-token-issuer` and later `platform/bootstrap-cert-controller`.
2. Store signatures in Zot with the images.
3. Add registry smoke tests that sign a small image and verify the signature can be checked.
4. Add Kubernetes admission policy in audit or warn mode.
5. Move to enforce mode after all platform workloads use signed images.
6. Add negative smoke tests that confirm unsigned images are rejected.

Do not enable signed-only enforcement until image publishing, key management, emergency break-glass, and upgrade workflows are documented. Otherwise a lost key, expired identity policy, or unsigned urgent fix can block deployments.
