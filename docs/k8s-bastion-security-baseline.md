# Rocky 10.2 Bastion Security Baseline

Two explicit playbooks consume one reviewed private RPM baseline:

- `playbooks/k8s-bastion-fresh.yml` establishes package and normal boot-kernel desired state on an
  already-provisioned Rocky 10.2 bastion, then runs the existing `bastion_host`
  setup. It rejects retained bastion runtime/configuration paths and systemd units.
- `playbooks/k8s-bastion-security-maintenance.yml` plans an existing host's
  transition and requires exact interactive host/baseline confirmation on apply.

Both require one literal `--limit` host in `rocky` and `k8s_bastion`, outside
RKE2/server-service groups. Ordinary bootstrap, access, Podman and application
playbooks do not load the baseline. Both apply routes manage ordinary kernel
installation policy, retain fallback kernels and select the verified fixed normal
boot default. They do not reboot. VM provisioning, OS minor migration, cluster
convergence and standalone CLI replacement remain separate. No migration journal
or receipt is involved.

## Preparation Gate

The host must already report Rocky **10.2**, x86_64, with Python RPM/DNF bindings.
Prepare these conditions through the template/source owner before either route:

1. Effective DNF `releasever=10.2`, plus a matching enabled private
   `rocky_repository_policy` and `rocky_repository_policy_releasever: "10.2"`.
   `rocky_repository_policy_enabled` must be boolean `true`. Repository validation
   reuses the existing native validator in memory; it never edits repository files
   or changes `releasever`. A major-only `10` source fails even on a 10.2 OS.
2. HTTPS/TLS verification, RPM signature checking, and
   `skip_if_unavailable=false` on every enabled repository. Refresh their metadata
   separately under the source owner's authorization. Availability planning uses
   cache-only DNF; missing metadata or a missing selected remediation target fails.
3. Persist coherent host-scoped Podman intent: `podman_host_package_nevra` and,
   when declared, `platform_podman_package_nevra` must match the baseline's exact
   Podman target. Preserve unrelated hosts' pins. Do not supply package-policy
   overrides through `EXTRA_ARGS` or `-e`.

Source preparation for an existing 10.2 host is a separate reviewed prerequisite,
not an OS minor migration. A fresh VM should start from a prepared Rocky 10.2
template/repository configuration. Do not reuse historical minor-alignment routes.

No special manual kernel-policy preparation is required. On apply, the routes
manage `UPDATEDEFAULT=yes` and `DEFAULTKERNEL=kernel-core` in
`/etc/sysconfig/kernel`, plus DNF `installonly_limit=0` to retain installed fallback
kernels. Missing/ordinary kernel policy is admitted; custom shell content,
duplicate assignments and unsafe existing policy files are rejected. The prepared
host's native `/etc/dnf/dnf.conf` must exist; its existing permissions, other DNF
settings and unrelated kernel-policy comments are preserved. The template must supply its
ordinary bootloader/grubby integration. These settings and subsequent boot-entry
checks are not proof of Rocky 10.2 vendor/local scriptlet behavior.

## Private State

With inventory `config/inventories/<environment>/hosts.yml`, place the baseline at
`config/files/k8s-bastion/<environment>/security-baseline.yml`. The two routes load
it into the **`rocky_security_baseline` namespace only**. Do not add it to
inventory `group_vars`, `vars_files` on ordinary routes, or environment extra vars.

The file contains exactly `id`, `assessed_on` (quoted ISO date), `releasever`
(`"10.2"`) and a nonempty `packages` list. Each package row has exactly:

| Field | Meaning |
| --- | --- |
| `name` | Literal RPM name; duplicate names and package patterns are rejected. |
| `arch` | `x86_64` or `noarch`. Unexpected installed architectures fail closed. |
| `required` | Boolean. Install when absent if true; otherwise update only if already installed. |
| `floor` | Minimum acceptable `epoch:version-release`, from reviewed vendor fixes or base-package policy. |
| `target` | Exact reviewed remediation EVR, at least the floor. No automatic latest selection. |
| `advisories` | Unique `RLSA-YYYY:number` IDs; empty for base-package minima without an assessed advisory. |

The mandatory set covers the effective existing `bastion_host_base_packages`,
`k8s_bastion_os_packages`, `platform_base_packages`, SSH client/server, CA trust,
normal kernel core/modules, Podman and its versionlock provider. The existing
Rocky `vim` virtual provide maps to `vim-enhanced`. Review the required subset
against those roles; do not make the entire audit footprint required on new VMs.

Native `rpm.labelCompare` determines ordering, including epochs, numeric releases,
tilde and caret. At/above-floor packages are preserved, including versions newer
than the selected remediation. Below-floor packages and absent required packages
use only exact selected NEVRAs. Retained older install-only kernels do not cause
perpetual reinstalls. Normal and debug families remain distinct; debug packages
must be optional. A boot choice requires normal `kernel-core` and
`kernel-modules-core` at the **same EVR**, meeting both floors. Select the newest
already-installed matching fixed pair using native RPM ordering; otherwise
install the reviewed target pair. If no fixed pair exists and either installed
component is newer than that target, require policy review rather than a downgrade.
Debug kernels cannot satisfy the pair.

Podman is the deliberate exception to floor-only satisfaction: the existing owner
requires an exact package/versionlock. A newer installed Podman fails for policy
review rather than being downgraded or relocked to an older target. Package/lock
tasks are shared with ordinary `podman_host`, preserving unrelated lock lines.
Direct task inclusion avoids registry remaps, kernel/OverlayFS setup, Quadlet
directories and socket actions. The ordinary caller retains its existing downgrade
and weak-dependency behavior. The security callers select `allow_downgrade: false`
and `install_weak_deps: false`, including provider bootstrap.

### Native Transaction Preview

Admission executes real DNF resolution with the **proposed** Podman versionlock,
preserving the shared owner's unrelated lock lines. A private temporary plugin
configuration points the enabled native versionlock plugin at this proposed list;
other plugin configurations remain effective. The installed lock and repository
configuration are not changed by check. Temporary configuration/history state is
cleaned on both success and failure. No transaction or RPM download is performed
by this preview, though native metadata/cache handling can use cache files.

The preview resolves all selected packages and Podman as one batch, including
required dependencies. It rejects downgrades, unmatched removals/obsoletes and
fallback-kernel erasures, and requires every exact requested package in the
projected result. Ordinary upgrade cleanup of an older same-name/arch package is
reported as replacement. An unrelated lock conflict fails rather than disabling
the versionlock plugin.

On a fresh host without the provider, retained lock rules are rejected. Resolve
the exact provider bootstrap separately and preview the full exact batch; the
literal Podman goal constrains the proposed sole lock until the plugin exists.
After the shared provider bootstrap, apply repeats resolution with the actual
installed plugin **before** publishing the lock and applying the batch. Disabled
plugins or a custom versionlock-list path fail closed. This supports a fresh host
without manually preinstalling the provider, while preserving existing lock policy.

## Operator Sequence

Quiesce ordinary convergence, other package managers and out-of-band repository,
lock or boot-policy edits. Ansible's package-manager lock does not serialize this
entire multi-task operation. Review and commit private desired state with the
writer stopped; keep it coherent throughout maintenance and subsequent access
convergence. In particular, **the old ordinary Podman pin can downgrade a newly
remediated host**. Promotion is required before this route admits package writes,
for both a new host and an existing host. Do not promote unrelated fleet pins.

After preparation, use the existing container-backed targets (fictional names):

```bash
# Fresh host: packages, fixed normal boot default and host layout, before access.
make check ENV=example PLAYBOOK=playbooks/k8s-bastion-fresh.yml LIMIT=bastion-example
make apply ENV=example PLAYBOOK=playbooks/k8s-bastion-fresh.yml LIMIT=bastion-example

# Existing host: explicit plan, then an attended package-maintenance window.
make check ENV=example PLAYBOOK=playbooks/k8s-bastion-security-maintenance.yml LIMIT=bastion-example
make apply ENV=example PLAYBOOK=playbooks/k8s-bastion-security-maintenance.yml LIMIT=bastion-example
```

The maintenance apply displays the current plan and asks for
`apply bastion-example <baseline-id>`. The prompt explicitly authorizes package
updates **and normal boot-default selection**, preserving fallbacks without
rebooting. An empty/noninteractive/mismatched answer fails before changes.
Check mode requires no confirmation. It resolves the proposed transaction even
when the shared package task must skip its own DNF check because the on-disk
lock/provider is still old or absent. It also predicts kernel-policy/default
changes without writing those files or selecting a boot entry.

Repeat the selected apply and require zero changes, then run the check again.
Fresh replay is supported until bastion access is deployed; after that use the
maintenance route. Continue fresh provisioning with the ordinary accounts/SSH and
access steps in [Kubernetes Bastion](k8s-bastion.md#apply-workflow), using the same
persisted Podman pin. CLI artifact qualification remains with the existing
version/checksum installer; an RPM baseline does not fix `/usr/local/bin` copies.

Package installation uses fixed specs, no `latest`, `distro-sync`, downgrade,
auto-erasing or weak-dependency installation. Following provider bootstrap and
replanning, the existing shared lock/package implementation applies Podman and the
remaining selected packages together; it does not apply the rest beneath the old
Podman lock. Native DNF
may install/upgrade necessary dependencies and execute vendor scriptlets, including
service actions. Review the actual solver transaction during check; this is not a
promise of zero service interruption. Ansible/DNF may use temporary/cache files.
Kernel policy, provider bootstrap, lock publication, the package batch and boot
selection are not one atomic transaction. On failure, retain state, inspect it and
repeat planning before an authorized retry. There is no automatic rollback.

Every plan and final report includes the desired normal kernel, the selected boot
default, whether that selected default meets the floor, and the running kernel's
floor status. These observations run even when no package changes are needed or
the running kernel is already fixed. Before selection, verify the matched pair,
regular root-owned kernel image, its exact normal-core RPM ownership and its
grubby boot entry. Re-read and verify the selected default after apply.

`kernel_activation_pending: true` means the running kernel differs from the chosen
normal pair. The running kernel can meet the floor while still differing from the
desired next boot. Reboot and post-boot verification require separate authorization.
Running processes may also retain old libraries; package completion is not proof
of process remediation. Native Rocky 10.2 scriptlet/boot qualification is still
required; no prevention guarantee is made for arbitrary vendor/local hooks.

## Offline Verification

`tests/python/test_rocky_security_baseline.py` executes the shipped task graph with
target I/O doubles and a connection plugin that forbids native target I/O. It
covers source/scope/OS refusal, fresh-state rejection, authorization, namespaced
defaults, package-only Podman reuse, lock preservation and zero-change replay.
`test_podman_host_role.py` and `test_rocky_repository_policy.py` retain the shared
consumer contracts. Run these in the existing Ansible toolbox.

`test_rocky_security_baseline_native.py` uses native RPM bindings.
`test_rocky_security_solver_native.py` runs real DNF/libsolv resolution over
disposable metadata-only RPMs in a temporary RPM database. Its plugin I/O adapter
exercises native DNF filtering/config parsing, proposed-lock preservation,
dependency resolution, rejection paths, cleanup and replay. It does not qualify
the vendor versionlock implementation. Both are standard-library `unittest`
scripts runnable in a cached Rocky image with network disabled. A skip in the
Ansible toolbox, which lacks RPM/DNF bindings, is not native verification.

Offline tests do not establish target repository freshness or its actual solver
result, RPM signatures/scriptlet behavior, bootability, or post-maintenance access.
