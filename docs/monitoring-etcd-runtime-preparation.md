# Stopped Monitoring etcd Runtime Preparation

`playbooks/monitoring-etcd-runtime-prepare.yml` prepares data ownership and security
policy after the [target-local stopped stage](monitoring-etcd-stopped-stage.md).
It selects the complete three-host monitoring cohort in one linear batch and
authenticates every host before any preparation write.

## Prerequisites

The earlier [initial host-preparation entry](monitoring-etcd-host-preparation.md)
runs before PKI/staging and preserves disabled firewalld. Its completion alone
does not satisfy this route's active-firewall prerequisite.

- Exact installed target-local PKI and stopped bundle/Quadlet, inactive inventory
  intent, no generated units, etcd processes, containers, listeners or bootstrap
  markers, and an empty dedicated XFS data mount.
- Preinstalled Podman matching explicit `podman_host_package_nevra` and the
  standard protected versionlock configuration, with the pinned image preloaded.
  Admission checks the installed RPM and persisted lock/plugin configuration;
  it does not invoke DNF or qualify solver behavior.
- Preinstalled Python/cryptography, namespace and security tools, container SELinux
  policy, and firewalld Python bindings. This route installs no packages or images.
- Enforcing SELinux and already active/boot-enabled firewalld, with explicit
  `firewalld_service_enabled: true` and `firewalld_service_state: started`.
- Protected existing `/var/lib/platform-config` for the firewall manifest.

The initial state must be coherent: root-owned empty data, no etcd local SELinux
mapping, labels matching existing policy, no manifest and none of the desired
etcd rich rules in runtime or permanent policy. Completed replay requires the
exact prepared successor. Partial/mixed state, conflicting policy, unsafe files
and failed observations are rejected for review, without repair or cleanup.
Local SELinux entries must be the exact etcd mappings or demonstrably unrelated
literal/subtree mappings or equivalences; ambiguous regular expressions are rejected.

Exclude concurrent PKI, lifecycle, package, firewall, SELinux and out-of-band
mutations. The existing native PKI/staging checks acquire their own locks during
inspection; those locks do not span separate Ansible preparation tasks.

## Commands and Changes

After separate approval for managed-host execution:

```bash
make check ENV=dev PLAYBOOK=playbooks/monitoring-etcd-runtime-prepare.yml LIMIT=monitoring
make apply ENV=dev PLAYBOOK=playbooks/monitoring-etcd-runtime-prepare.yml LIMIT=monitoring
```

`dev` is an example. Check mode is read-only and predicts whether preparation is
required. Normal execution repeats all-host admission, then reuses existing tasks
to perform only:

1. Empty data-directory ownership `10001:10001`, mode `0700`, without recursive
   ownership changes or storage creation.
2. The existing config/data `container_file_t` mappings and filesystem relabeling.
3. The existing source-scoped client/peer rules in runtime and permanent firewalld
   policy, followed by the existing root-owned `0644` manifest.

It verifies complete preparation, executes the actual tasks a second time with
zero changes required, and reauthenticates stopped state and policy read-only.
Unrelated firewall rules remain intact; presence of these allow rules is not a
claim that the entire zone excludes every other client.

The playbook does not change PKI or configuration bytes, reload systemd, generate
units or start services. A daemon reload would generate the staged Quadlet and
invalidate the current absent-unit contract. Unit generation and target-local
bootstrap require their own later handoff; ordinary controller-PKI convergence
is not a substitute.

## Verification Limits

Preparation does not authorize bootstrap. The separate
[isolated validation](monitoring-etcd-validation.md) remains invocation-specific
and uses temporary data; preparation is not a new prerequisite for that proof.
Real XFS, native firewall effects, enforcing service-domain SELinux access,
host-network `:Z` behavior and three-member networking require target qualification.
Failures may leave partial preparation and do not imply rollback or safe retry.

Focused local checks use only the runtime-preparation test files and directly
affected shared-task regressions through the sanitized dev container. Command
doubles establish orchestration and failure handling, not native host readiness.
