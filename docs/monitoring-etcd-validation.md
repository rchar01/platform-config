# Isolated Monitoring etcd Validation

`playbooks/monitoring-etcd-validate.yml` tests the local client and peer TLS
listeners using the authenticated [stopped-stage bundle](monitoring-etcd-stopped-stage.md).
It selects exactly the complete three-host monitoring cohort in one linear batch.
Every host must pass read-only admission before any disposable test starts.

## Prerequisites and Commands

Complete initial PKI and stopped staging on all three hosts first. Retain the
same private inventory, reviewed sources, exact preloaded etcd image and inactive
service intent. Fresh, partial, drifted or consumed staging is rejected. The
existing PKI and destination directory locks cover the test; exclude concurrent
lifecycle, PKI and out-of-band operations.

The target requires root, Python with the existing PKI cryptography dependency,
Podman, `nsenter`, `ip`, protected `/run`, and effective `CAP_SYS_ADMIN` and
`CAP_NET_ADMIN` for the isolated namespace. Existing stopped-stage checks also
require the declared local IPv4, empty XFS data mount, absent service owners and
the exact preloaded image. No prerequisites are installed or repaired.

After separate approval for managed-host execution:

```bash
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-validate.yml LIMIT=monitoring
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd-validate.yml LIMIT=monitoring
```

`dev` is an example. Check mode is read-only and reports `prerequisites-only`;
it does not run containers or claim a previous test succeeded. Normal execution
checks all hosts, runs each disposable test, and requires an all-host read-only
post-check. It reports `validated-this-invocation` only after complete evidence.
The transient test reports changed; the post-check reports no changes. There is
no readiness receipt or cached success, so another normal invocation reruns the
test rather than replaying a stored result.

## What the Test Does

The target reauthenticates installed helper/trust/CA/certificate inputs and the
exact staged files. It holds protected source and destination bindings while
copying the configuration and PKI into a fresh root-only
`/run/platform-etcd-validation-*` workspace. Private keys never leave the target.
The workspace parent must be inode-disjoint from protected PKI/exchange and
staged-bundle directories, including alternate mount paths. Only temporary
copies receive container SELinux relabeling.

The pinned image runs as `10001:10001` with no external network, no published
ports, no capabilities, no-new-privileges, a read-only root filesystem and bounded
private tmpfs data. Image pulls, image volumes, restart policy and systemd
integration are disabled. A separate 120-second container runtime limit bounds
an orphaned process. The test enters the owned, descriptor-pinned network
namespace and assigns the authenticated node IPv4 to its loopback interface only.
Container-local host mappings provide deterministic peer certificate DNS checks.
The data tmpfs uses Podman's `U` option to derive ownership from `10001:10001`,
`mode=0700`, and `notmpcopyup`; it never changes host data ownership.

etcd 3.6.14 does not serve client TLS until its initial Raft publication succeeds.
A lone fresh member of the real three-member configuration therefore cannot
prove both TLS listeners. This test makes exactly four temporary configuration
changes:

- Client and peer listen addresses become `0.0.0.0` inside the isolated namespace.
- Initial membership becomes the local member alone.
- The cluster token becomes `isolated-<bundle-revision>`.

The member identity, advertised DNS, TLS paths, client-certificate requirements,
logging and remaining configuration stay unchanged. The temporary singleton
creates disposable Raft/WAL data; it does not bootstrap the real cluster.

For both client `2379` and peer `2380`, the probe requires the reviewed CA,
expected server DNS, exact installed leaf DER fingerprint, authenticated client
certificate and a bounded successful HTTP response (`/version` or `/members`).
It also requires rejection of wrong server trust, wrong server hostname, missing
client credentials and a foreign client certificate. Timeouts and connection
failures are not accepted as certificate rejection. Valid requests bracket the
negative probes. The local dual-purpose leaf acts as the probe client; this does
not qualify future Patroni client credentials.

## Cleanup and Limits

Cleanup uses only the newly created, ownership-checked CID. Successful proof
requires a running owned container, bounded stop, clean exit, removal and verified
absence before deleting its own workspace. It then reauthenticates the original
files and checks the real stopped/empty state again. Unknown CID, failed cleanup
or hard interruption retains temporary state for review; subsequent admission
rejects retained workspaces/etcd owners. Do not delete that evidence or retry
automatically. The runtime cap is not a cleanup guarantee.

The real bundle, pointer, Quadlet, installed PKI, data mount and service state are
not modified. The helper is sent through Ansible, not installed. There are no
package, firewall, SELinux-policy, data-ownership or systemd actions.

This is local listener/configuration evidence for a derived singleton, not proof
of three-node DNS/routing, quorum, host-service SELinux access, production data
permissions, bootstrap, activation, failover or rotation. The existing
controller-source bootstrap contract remains separate.

## Focused Development Checks

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 600s \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_monitoring_etcd_isolated_validate.py \
  tests/python/test_monitoring_etcd_isolated_native.py \
  tests/python/test_monitoring_etcd_image_proof.py
```

The orchestration tests use command doubles; native tests exercise actual TLS
sockets and controlled runtime failures. Neither substitutes for executing the
shipped route with the pinned etcd image and target Podman/SELinux. Image-backed
and managed-host qualification must be recorded separately.

### Opt-In Image-Backed Proof

`tests/integration/test-monitoring-etcd-isolated.sh` exercises the shipped
temporary-copy, runtime, TLS probe and cleanup functions with the actual pinned
image. It uses synthetic CA/leaf material, the existing templates and closed
bundle validator. DNS-only and DNS-plus-IPv4 leaves must both pass client/peer
positive and negative TLS probes. Malformed configuration must fail with owned
cleanup. A separate real 120-second runtime-cap case must reject success, retain
its evidence and complete explicit fixture-only recovery. Timing, OOM and runtime
error checks prevent an early crash from passing as timeout evidence.

Prepare tooling separately, then export its immutable `sha256:` image ID as
`PLATFORM_ETCD_VALIDATION_TEST_IMAGE`. The tooling image needs Rocky-compatible
Podman, `ip`, `nsenter`, Python, cryptography, Jinja2 and PyYAML, plus the exact
etcd reference already present in its nested rootful store. Native strict-TLS
preload preserves that digest reference; a generic image archive import may not.
The local qualification fixture uses VFS storage and cgroupfs/file events.
Package installation and public registry access belong to preparation; the test
itself never installs or pulls.

```bash
TMPDIR=/tmp/opencode bash tests/integration/test-monitoring-etcd-isolated.sh
```

The wrapper requires rootless outer Podman and grants privilege only inside that
disposable user namespace, for nested Podman and namespace operations. It mounts
eight fixed public source files read-only, clears inherited image/environment
variables and uses no external network, host engine socket, private inventory,
home or SSH-agent mounts. The helper's inner etcd container retains its ordinary
non-root/capability restrictions. Successful outer cleanup is CID-bound; failed
outer containers and logs are retained for explicit review.

This qualifies the exercised image/helper/runtime combination. It does not run
the full installed-PKI/all-host Ansible route, a production XFS mount or enforcing
host-service SELinux. It does not simulate actual SSH loss or establish real
three-member networking, bootstrap or availability.
