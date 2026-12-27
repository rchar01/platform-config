# podman_host

Prepares hosts to run Podman-managed service containers.

The role depends on `podman_registry_remaps` and `container_runtime_kernel`,
installs one exact Podman RPM, creates the system Quadlet directory at
`/etc/containers/systemd`, and manages `podman.socket`. The kernel dependency
ensures OverlayFS is loaded for every `podman_host` invocation. Its policy
exception is enabled by default; see the
[`container_runtime_kernel` role](../container_runtime_kernel/README.md) for the
fail-closed opt-out behavior.

Inventory must set `podman_host_package_nevra` to an exact x86_64 Podman NEVRA,
including epoch. The role supports deliberate downgrades, verifies the installed
RPM identity, installs `python3-dnf-plugin-versionlock`, and atomically replaces
only Podman entries in `/etc/dnf/plugins/versionlock.list`. Unrelated locks and
comments remain intact. The role rejects bare package names before package or
socket changes.

The exact RPM must remain available from an enabled approved repository for a
fresh install, reinstall, or downgrade. Versionlock constrains normal DNF
transactions; it does not retain RPM payloads and can be bypassed by deliberately
disabling DNF plugins. Promote Podman by qualifying a new NEVRA, updating
inventory, converging the role, and running container-runtime smoke checks.

The socket is disabled and stopped by default because service roles should run
containers through systemd units unless inventory explicitly enables the API
socket. The kernel prerequisite does not alter Podman packages, Quadlets, socket
settings, or the Podman storage driver.

`tasks/validate.yml` holds the shared package/storage input assertions. The
OpenBao preparation preflight includes these tasks directly with separately
resolved defaults, avoiding role dependencies and runtime convergence during
its read-only guard.

The [`podman_registry_remaps` dependency](../podman_registry_remaps/README.md)
optionally maps logical image prefixes to physical registry locations before
Podman package convergence. Direct `location` remapping has no fallback to the
logical upstream registry when the managed entry is effective:

```yaml
podman_host_registry_remaps:
  ghcr.io/example/service: registry.example.test/example/service
```

Different inventories may select different physical locations while service
roles retain one reviewed logical image reference. Registry trust,
authentication, precedence behavior, and independent active-service maintenance
are documented by the dependency role.

`podman_host_storage_contract_enabled` optionally requires an exact dedicated
XFS mount at `podman_host_storage_mountpoint` before Podman or its API socket is
used. The contract verifies an exec-capable `ftype=1` filesystem and requires
effective rootful Podman storage to use `overlay` at `podman_host_graphroot`.
The role validates storage created by another role; it does not partition,
format, mount, migrate, or remove container state.

Initial [monitoring preparation](../../docs/monitoring-etcd-host-preparation.md#podman-6-single-image-store)
also requires a single image store for its exact 6.1.4 RPM. For that caller
the storage task verifies the installed configuration before `podman info`.

This role does not deploy application containers. Service roles such as
`zot_registry`, `openbao`, and `gitlab_runner` own their own configuration,
environment files, Quadlet unit templates, firewall rules, and service lifecycle.
