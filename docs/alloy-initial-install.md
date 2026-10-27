# Fresh Host-Native Alloy Installation

This workflow installs one fresh Alloy collector using the existing client PKI
exchange and guarded initial-start tasks. Initial issuance has **no predecessor**:
use `issue`, not `renew`. The renewal preflight is for a later lifecycle and is
not part of this sequence.

All playbooks require `--limit` naming exactly one inventory host. Use reviewed
private inventory for host settings, identities, trust, transport and source pins.
The playbooks select fixed task entries; they do not enroll groups or run through
`site.yml` or the blocked combined `monitoring.yml` playbook.

## Inputs

Select a host intended to use the **host-native RPM** collector. These playbooks
do not install or convert a Quadlet collector. In the monitoring HA design,
monitoring nodes use Quadlet Alloy and other Linux VMs use host-native Alloy;
choose the first host accordingly rather than changing its process owner implicitly.
The initial native contract fixes `grafana_alloy_storage_dir` to
`/var/lib/alloy/data`. A separately provisioned monitoring-node volume is not
automatically that RPM collector's data directory.

Before creating a request, review the
[Alloy initial inputs](../roles/grafana_alloy/README.md#guarded-initial-start) and
[client PKI inputs](../roles/pki_host_local_certificate/README.md#initial-client-request-and-staging).
Use separate Loki and Mimir services, subjects, keys and roots when both outputs
are configured. Both requests must bind the same final signer-inventory snapshot.

For each writer, the private PKI variables must select:

```yaml
pki_host_local_certificate_operation: issue
pki_host_local_certificate_profile: client-p384-sha384-v1
pki_host_local_certificate_service_adapter: client-stage-v1
pki_host_local_certificate_current_cert_sha256: "none"
pki_host_local_certificate_current_cert_path: ""
```

The service must match `grafana_alloy_initial_writers[writer].service`; target and
requester principal must match the inventory hostname. Bind the reviewed subject,
duration, trust ID, final inventory hash and minimum remaining validity through
the existing PKI variables. For `<writer>` equal to `loki` or `mimir`, use:

| PKI variable | Alloy initial path |
| --- | --- |
| `pki_host_local_certificate_state_root` | `/var/lib/platform-config/pki/alloy/<writer>` |
| `pki_host_local_certificate_pending_root` | `/etc/alloy/pki/<writer>/tls-pending` |
| `pki_host_local_certificate_versions_root` | `/etc/alloy/pki/<writer>/tls-versions` |

Provision the protected parent directories, reviewed trust sources, request signer
and selected exchange access as described in [PKI Exchange Setup](pki-exchange-setup.md).
Keep each writer's exchange/config/spool paths separate. The generic PKI plays
consume one reviewed service's variables per invocation; they do not infer a writer
from path names or select package coordinates. Existing request/staging plays
retain their PKI repository-policy dependency and all client validators.

For the separated filesystem flow, select
`pki_host_local_certificate_transport: filesystem` and an existing non-root
transfer account. Preinstall Python 3 with `cryptography`, OpenSSL and
`ssh-keygen`. Preparation validates the transfer account's local traversal, not
its SSH/SFTP login. It does not provision accounts, keys or access. Protocol signer
trust, telemetry client CA trust and the HAProxy server CA remain separate inputs.

## Ordered Workflow

| Step | Playbook | Result |
| --- | --- | --- |
| 1 | `grafana-alloy-boundary.yml` | Controller-only pre-CSR boundary hashes; supports check mode |
| 2 | `pki-client-prepare.yml` | Filesystem-only helper/trust/exchange preparation; read-only check mode |
| 3 | `pki-client-request.yml` | Target-local fresh key and signed public request for one writer |
| Handoff | Existing `platform-tools` offline signing and exchange | Reviewed signed response; the leaf key stays on the target |
| 4 | `pki-client-stage.yml` | Authenticated immutable client version for that writer |
| 5 | `grafana-alloy-stage.yml` | Installed/configured Alloy with disabled/stopped intent |
| 6 | `grafana-alloy-initial-prepare.yml` | Exact initial control inputs and process-owner protection |
| 7 | `grafana-alloy-initial-start.yml` | Guarded first enable/start after reviewed active intent |

1. Run boundary review with draft signer inventory, its matching hash, the pinned
   tools artifact and intended Alloy settings. Review and insert the emitted
   boundary hashes into signer inventory, then update its SHA-256 references before
   issuing either request. Version IDs are normalized during boundary generation;
   certificate paths are not needed until staging/configuration.
2. For each writer, run preparation check, normal preparation, a real second
   preparation with **zero changes**, then a zero-change preparation check.
   Preparation creates no leaf key, CSR, pending/version root or request payload.
   Its exact-state check runs the existing request helper with `--check`, proving
   requester-key/trust binding without issuing a request. A fresh check observes
   prerequisites only; native trust/key authentication requires the prepared state.
   Shared helpers may already be exact from another identity; drift, partial trust,
   retained request/version state and nonempty service exchange fail without repair.
   Preparation is initial-only: do not repeat it after request creation. Keep
   supported PKI operations and out-of-band changes exclusive throughout.
3. Run request publication once for each configured writer using its own private
   variable set. Complete the separate offline approval/signing/transfer handoff,
   then run response staging with the same reviewed inputs. Request replay must
   return the same authenticated ID; repeat normal staging with zero changes.
   Finish signing, transfer and first staging within the signed request lifetime
   (inventory default `3600` seconds). Transfer only the three public request and
   six public response files listed in PKI Exchange Setup. No payload or leaf key
   passes through Ansible. Use a reviewed inventory TTL, not a transport override.
4. Record the returned authenticated `version_path` in the private Alloy settings:
   `<version_path>/fullchain.crt` and `<version_path>/tls.key`. Provision the reviewed
   server CA file matching each configured CA hash. Keep role intent
   `grafana_alloy_enabled: true`, `grafana_alloy_service_enabled: false`,
   `grafana_alloy_service_state: stopped`.
5. Run Alloy staging. It rejects active, enabled, masked, foreign or unknown units and
   retained process-owner protection before ordinary convergence. It reuses the
   existing role for RPM/configuration installation. Check mode can predict
   changes; it does not prove native config validation on an absent RPM.
6. Run initial preparation after staging has completed, including its handlers.
   Preparation authenticates the credentials and installed configuration and
   installs only absent control inputs. From this point ordinary convergence is
   blocked: use the initial status/start/recovery entries.
7. For an approved first start, change the reviewed private service intent to
   `grafana_alloy_service_enabled: true` and `grafana_alloy_service_state: started`.
   Invoke initial start separately. It uses the already prepared files, checks
   signed validity admission, starts Alloy and records local readiness.

The existing Make entry points run Ansible in the dev container. For example,
using an illustrative host name and a reviewed writer-variable file available
inside that container:

```bash
make check ENV=dev PLAYBOOK=playbooks/grafana-alloy-boundary.yml LIMIT=collector-01
# Finalize signer inventory and its hashes before per-writer preparation.
make check ENV=dev PLAYBOOK=playbooks/pki-client-prepare.yml LIMIT=collector-01 \
  EXTRA_ARGS='-e @/platform-private/config/pki/collector-01-loki.yml'
make apply ENV=dev PLAYBOOK=playbooks/pki-client-prepare.yml LIMIT=collector-01 \
  EXTRA_ARGS='-e @/platform-private/config/pki/collector-01-loki.yml'
# Repeat this preparation apply: require changed=0, then repeat its check.
make apply ENV=dev PLAYBOOK=playbooks/pki-client-request.yml LIMIT=collector-01 \
  EXTRA_ARGS='-e @/platform-private/config/pki/collector-01-loki.yml'
# Offline review, signing and response transfer occur here.
make apply ENV=dev PLAYBOOK=playbooks/pki-client-stage.yml LIMIT=collector-01 \
  EXTRA_ARGS='-e @/platform-private/config/pki/collector-01-loki.yml'
# Repeat staging: require changed=0. Complete the same sequence for Mimir if configured.
make apply ENV=dev PLAYBOOK=playbooks/grafana-alloy-stage.yml LIMIT=collector-01
make apply ENV=dev PLAYBOOK=playbooks/grafana-alloy-initial-prepare.yml LIMIT=collector-01
# Review active desired state and approve first start before this separate action.
make apply ENV=dev PLAYBOOK=playbooks/grafana-alloy-initial-start.yml LIMIT=collector-01
```

Request, response-stage, initial-prepare, initial-start and initial-recover reject
check mode. Boundary, PKI preparation, stopped staging and initial status support
it. Examples are separate phases, not an unattended installation script.

The preparation entry is task-only and requires its runtime already installed;
it does not invoke repository-policy dependencies. Existing request/staging plays
retain those dependencies and their GitLab support. The separated preparation
route does not add a monitoring CI selector or change the signed exchange.

## Status, Recovery And Acceptance

`grafana-alloy-initial-status.yml` authenticates the prepared initial inputs and
reports their status without mutation. An interrupted start uses
`grafana-alloy-initial-recover.yml`, which authenticates retained intent and
restores disabled/inactive state. Recovery does not retry the start or turn a
failed activation into success. Preserve unknown or failed records for review.

Keep lifecycle work and out-of-band file/service edits exclusive during the
sequence. A local `/-/ready` result does not establish Loki/Mimir ingestion:
receiver deployment, routing, strict TLS/client identity acceptance and a stored
canary query remain separate acceptance work. These initial-only plays do not
implement certificate rotation or operational rollback.
