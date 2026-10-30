# Registry Operations

The fixed registry routes configure a fresh, already-provisioned Zot host using
target-local filesystem certificate exchange. `platform-ci` owns the GitLab jobs;
private inventory owns topology, trust, storage intent and component/source pins.
VM creation remains in `platform-infra`.

## Prerequisites

- Complete the [Rocky Ansible-access preparation](ansible-host-bootstrap.md).
  SSH, the inventory-selected Python interpreter and passwordless non-TTY sudo
  must already work. Host configuration does not bootstrap its own connection.
- Require exactly one `registry` host in `rocky`, `container_hosts` and
  `storage_volume_hosts`, disjoint from `registry_clients`, `gitlab_runners`,
  RKE2 and OpenBao. Client preparation and smoke require nonempty
  `registry_clients`; clients may be Runner hosts.
- Select `pki_host_local_certificate_transport: filesystem`, initial `issue`,
  adapter `zot-v1`, and empty controller certificate/key sources. Configure the
  existing lifecycle identity, reviewed trust/CA pins and fixed exchange root/UID.
  See [PKI Exchange Setup](pki-exchange-setup.md).
- Pre-provision operator transfer access. Only the signed three-file request and
  six-file response use the host exchange directories; pending private keys,
  trust and lifecycle state are outside that access.
- Review storage disk identity and initialization intent before any apply. Exactly
  one declared mounted volume must contain `zot_registry_data_dir`; unrelated or
  overlapping data mounts fail. Stage also verifies the actual mounted storage
  and requires the effective volume/layout `initialize` value to be boolean false
  before reaching Zot tasks. Keep registry images and the operational controller
  image independently available.

## Fixed Routes

Each invocation accepts only `--inventory ABS` and `--controller-vars ABS`:

```bash
./scripts/in-container bash scripts/platform-config-operation registry-host-plan \
  --inventory /outside-git/inventory/hosts.yml \
  --controller-vars /outside-git/controller-vars.json
```

Paths must be accessible inside the container. Controller JSON is an owner-private
regular file using the existing [transport-only schema](storage-check.md#storage-apply).
It cannot override lifecycle state, certificate coordinates or inventory values.
The launcher validates and snapshots it before inventory execution, then checks
selected-host key coverage. It accepts no node, limit, arbitrary playbook or extra
arguments.

| Automatic plan | Separately approved action | Scope and work |
| --- | --- | --- |
| `registry-host-plan` | `registry-host-apply` | Registry only: existing bootstrap and base-OS playbooks, each checked before apply and zero-change post-checked. |
| `registry-storage-plan` | `registry-storage-apply` | Registry only: storage check, apply, real second zero-change apply, read-only mounted verification. |
| `registry-stage-plan` | `registry-stage-apply` | Registry only: existing registry playbook, including firewalld, Podman, dormant Zot and reviewed CA trust. |
| `registry-clients-plan` | `registry-clients-apply` | All declared clients: guarded common host aliases, applied NSS verification, existing client tools and CA trust, with zero-change post-check. |
| `registry-pki-request-plan` | `registry-pki-request` | Registry only: read-only readiness, then existing target-local request/export route. |
| `registry-pki-activate-plan` | `registry-pki-activate` | Registry only: read-only authenticated lifecycle readiness, then existing response import/activation route. |
| `registry-stopped-repair-plan` | `registry-stopped-repair` | Registry only: finalize a failed initial activation and correct the stopped Zot 2.1.17 image source; real zero-change replay and post-check. |
| `registry-smoke-plan` | `registry-smoke` | Registry and all clients: input/trust plan, then existing API/UI/OCI/Podman/Helm smoke and zero-change registry/client post-check. |

Every phase requires complete successful evidence before the next command. A zero
Ansible exit code with missing, failed, unreachable, ignored or rescued host
results is insufficient. Plans allow predicted changes; preflights, post-checks,
storage verification and the second storage apply must report zero changes.

Host, storage and staging routes require an absent or masked/stopped Zot service,
empty/absent registry data, and no existing PKI lifecycle state. They are fresh
preparation routes, not active-registry maintenance. Staging installs the native
PKI helper and its Python cryptography dependency while leaving Zot dormant.
Inventory defaults are resolved separately so explicit values retain precedence.

Staging prepares the rootful `zot_registry_image` before writing the Quadlet.
Use a reviewed digest reference at a reachable registry in private inventory.
Normal preparation pulls a missing image with strict TLS and inspects its local
identity; check mode predicts the pull without downloading. Request and activation
readiness require the selected image already present and inspected, including
check-mode observations. They never pull an image to satisfy that prerequisite.

Request/activation plans do not invoke certificate mutation in Ansible check
mode. Request readiness verifies staged bytes, signing tools/key metadata,
protected source pins and exchange parents; existing pending requests still go
through the helper's authenticated replay validation on apply. An initial issue
cannot create a new request over an active predecessor.

Activation uses authenticated target status. Completed replay is allowed without
needing an offline response again. An interrupted journal can require recovery;
restoring safety is not proof of successful activation. Terminal failed states
fail preflight, and the action still requires final `complete/none`. Actionable
activation checks the reviewed CA source before response import. The existing
helper owns validation and rollback.

### Stopped Image-Source Repair

Select `registry-stopped-repair` only for a failed **initial** Zot 2.1.17
activation. Its automatic plan is read-only; the separately approved action:

1. Authenticates the retained `not-activated` candidate, exact helper/trust/CA and
   dormant configuration, masked/inactive service, empty mounted data and absence
   of retained containers on the dedicated registry host. Journal-only status is
   insufficient: the probe also runs the exact protected helper's read-only
   candidate validators under its shared lifecycle lock.
2. Pulls and inspects the inventory-selected rootful image with strict TLS.
3. Uses the existing `target-recover` helper if required to finalize failure,
   retaining the signed request, installed certificate and terminal history.
4. Replaces only the image-source difference in the exact staged Quadlet, reloads
   systemd while keeping Zot masked, then verifies the stopped successor state.
5. Requires a real zero-change second action and a zero-change read-only post-check.

The admitted predecessor is the current template using
`ghcr.io/project-zot/zot:v2.1.17`; the successor is the same template using an
explicit registry's `/project-zot/zot@sha256:48b0c11c8c61a07246e047f22e02aad615816683fd8d8073b2862fb7ed0a3cc0`.
This is a source correction of the same runtime, not an image upgrade or a
general configuration repair. Both exact predecessor and successor are admitted
so an interrupted action can be reviewed and resumed. Unknown/partial artifacts,
another pending request, active/rollback state, unrelated configuration drift,
nonempty data and failed observations are rejected without cleanup.

After successful repair, select **`registry-pki-request`**, approve/sign the new
request offline, transfer its response, then select `registry-pki-activate` and
`registry-smoke`. The failed request remains terminal and cannot be retried. The
repair route stops being eligible once a new request exists. Do not rerun pristine
staging over retained PKI state. Exclude concurrent lifecycle, container, storage
and out-of-band configuration changes throughout repair; the CI writer lock does
not coordinate those activities. Image inspection is not runtime/TLS qualification.

### Client Enrollment

Client plan/apply also supports enrolling clients against an already-active
registry. Declare existing and future clients in private `registry_clients`,
including external Runner hosts when approved. Every invocation selects the
complete nonempty client group, disjoint from `registry`; partial limits are
rejected by `registry-clients.yml` itself as well as the fixed launcher.

The linear all-client barrier validates inventory aliases, protected `/etc/hosts`,
managed markers, unmanaged conflicts and selected cloud-init template metadata
before any client alias, tool or CA write. Only the shared `common` alias task
entries run; other common/base roles and their dependencies are not invoked.
The existing `platform_host_aliases` and
`platform_host_aliases_cloud_init_template` inventory values retain precedence.
The template selector defaults to `/etc/cloud/templates/hosts.redhat.tmpl`; set it
to `""` explicitly on clients without a managed cloud-init template directory.
An absent template in a trusted existing directory is left absent.

Review the **complete** per-client alias list: the default `[]` retains common's
existing removal contract, deleting its managed block from `/etc/hosts` and any
selected existing cloud-init template while preserving unmanaged entries. It
does not mean “leave an existing managed block unchanged.” Check mode validates
and predicts those changes without writing aliases or resolving future names.
Apply verifies every declared name through node NSS after alias writes and before
tools/trust. Failed resolution stops the play and retains the applied aliases for
review; it does not roll them back. The client route's zero-change post-check
includes alias files. Exclude concurrent host-file or cloud-init edits.

Node NSS success does not establish Runner job-container DNS, Podman availability,
registry TLS or push/pull acceptance. Keep the existing registry smoke and its
registry/client tool-and-trust post-checks as separate acceptance gates.

## GitLab Deployment Sequence

The `platform-ci` `registry-operations` component uses eight closed selectors and
two visible jobs: automatic plan and dependent blocking manual action. It stages
only selected SSH identities and the public files needed by the selected phase, fetches
an immutable config revision, and invokes the fixed routes. See that component's
`docs/registry-operations.md` for its exact File-variable contract.

Host/storage need only source-fetch CA trust. Stage/clients/smoke require the
registry validation CA source and exact digest. Smoke additionally requires one
canonical HTTPS registry origin and strict certificate validation on every host.
Both PKI phases additionally need the four reviewed
signer/policy trust sources. Request planning and execution share the same
read-only filesystem path checks; execution repeats them before writing.
Stopped repair uses those same four public trust sources and validation CA; it
does not copy htpasswd or consume certificate transfer payloads.

Authenticated stage/smoke jobs may supply the component's fixed protected htpasswd
File, and smoke jobs its password File. Private inventory selects authentication,
the htpasswd source and the dedicated smoke account; password lookups must preserve
bytes (`lstrip=false, rstrip=false`). The Zot copy task suppresses htpasswd logs and
diffs. Set the final authorization policy before requesting the first certificate:
ordinary convergence refuses active lifecycle-bound configuration drift.

1. Publish reviewed config/component revisions and bind their immutable private
   pins and an independently available operations-image digest. Qualify target
   GitLab CI expansion and protected variable/Runner access.
2. After the infrastructure/access handoff, select `registry-host`, then
   `registry-storage`, reviewing each plan before manual apply. After authorized
   disk initialization, commit `initialize: false` privately and start new plans
   on that revision.
3. Select `registry-stage`, then `registry-clients`. Confirm dormant Zot and
   reviewed client trust before requesting a certificate.
4. Select `registry-pki-request`. Retrieve only `tls.csr`, `request` and
   `request.sig` from the pre-provisioned host exchange. Carry the authenticated
   request ID through the separately authorized offline approval/signing process.
   Choose an inventory-effective integer TTL from 1 through 604800 seconds to
   accommodate the signer policy and actual turnaround; omission defaults to 3600.
5. Upload exactly `artifact`, `tls.crt`, `ca-chain.crt`, `fullchain.crt`, `response`
   and `response.sig` with the required ownership/modes to the host response
   directory. Select `registry-pki-activate` and separately approve its action.
6. Select `registry-smoke`. This is a mutating acceptance test: it writes retained
   OCI/image/chart artifacts. Its plan checks inputs and trust, not future
   push/pull success. Raw OCI upload redirects are disabled and upload locations
   must remain on the selected HTTPS origin. Podman and Helm use separate temporary
   authentication homes removed on success or failure. Complete strict TLS and
   zero-change post-checks before recording acceptance; qualify reboot persistence
   separately.

CI never receives the exchange payloads, leaf keys or offline signer keys, and
publishes no PKI artifacts. Source-fetch TLS trust is independent of registry CA
trust. Mutation jobs use the existing shared writer lock; finish all plans/reads
before mutation and exclude out-of-band work. Cancellation is not rollback.

The filesystem lane is issue-only. Active certificate renewal, registry credential
rotation, image publication, RKE2 worker pulls and production
qualification need their own reviewed procedures. Offline tests do not establish
the fresh VM, GitLab permissions, transfer access or live service acceptance.

## Offline Verification

Run the image and stopped-repair regressions in the isolated test container:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 900s \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_zot_registry_image.py tests/python/test_registry_stopped_repair.py
```

The repair fixture uses real signed requests/responses, the unchanged lifecycle
helper, native recovery and fresh request generation. It exercises the shipped
Ansible checks, template publication and zero-change replay, including rejection
of corrupt journal-only candidates before image preparation. Systemd, Podman and
mount observations are doubles and canonical paths are relocated; these tests do
not establish target image downloads, startup, TLS acceptance or live GitLab behavior.
