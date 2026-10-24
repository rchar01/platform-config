# bastion_host

Prepares a generic platform bastion host by installing basic tools and creating the `/opt/platform` directory layout.

Default layout:

```text
/opt/platform/
+-- bin/
+-- etc/
+-- lib/
+-- runtime/
```

## Cockpit

`bastion_host_disable_cockpit` defaults to `false` (unmanaged) and accepts only a
YAML boolean. Set it to `true` in the selected bastion's private host vars to
disable and stop `cockpit.socket`, then stop `cockpit.service` and disable its
boot enablement where supported. A static service stays static: it has no install
links, and repeatedly requesting disable would prevent zero-change replay.
Both unit files must already be installed. Packages are retained and units are
not masked. Selecting `false` later does not restart or re-enable Cockpit.

Validation and Cockpit management precede this role's package/directory tasks;
the existing repository-policy dependency still runs first. Check mode predicts
service changes without stopping or disabling units. Converged apply/check runs
report zero changes for Cockpit.

`playbooks/k8s-bastion-access.yml` runs this role before `podman_host` and
`k8s_bastion_access`. `playbooks/bastion-host.yml` also runs it, for hosts in the
`bastion` inventory group. See the
[operator workflow](../../docs/k8s-bastion.md#cockpit-listener).
