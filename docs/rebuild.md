# Rebuild

This runbook describes how to recreate hosts from a clean VM and converge them
to the current desired state.

The rebuild path is intentionally different from migrations. A rebuilt host
should not replay historical upgrade steps. It should receive the current VM
shape from `platform-infra`, current configuration from private inventory, and
current desired OS/service state from `platform-config`.

## Repository Responsibilities

```text
platform-template-builder
  builds current reusable VM templates

platform-infra
  creates VM CPU, RAM, disk, network, cloud-init, and inventory-shaped outputs

platform-config
  applies current desired OS and service state with Ansible

platform-private
  provides real inventories, group vars, host vars, access policies, and CA files

outside-Git secret store
  provides kubeconfigs, private keys, tokens, passwords, and other secrets
```

Do not add VM lifecycle, OpenTofu, Proxmox, or template-building logic to this
repository.

## Rebuild Categories

### Stateless

Use this path for hosts that can be recreated from config alone.

Pattern:

1. Recreate the VM with `platform-infra`.
2. Confirm private inventory points at the new host address and SSH user.
3. Run the approved host and service phases for the replacement host.
4. Run the relevant smoke or validation playbook.
5. Remove the old VM only after validation succeeds.

Examples:

- Kubernetes bastion host runtime and host configuration
- disposable runners, once registration is automated or token input is ready
- generic baseline Rocky hosts

### Stateful

Use this path for hosts that own persistent data.

Pattern:

1. Confirm a usable backup or existing storage volume is available.
2. Recreate the VM with `platform-infra`.
3. Follow the service's replacement procedure. Confirm storage identity and
   recovery order before any initialization or configuration write.
4. Restore or reattach data according to the service runbook.
5. Validate service health and data integrity.
6. Keep rollback information until the new host is accepted.

Examples:

- registries
- databases
- NFS-backed application hosts
- Kubernetes control-plane nodes

Stateful restore procedures belong in service runbooks or explicit maintenance
playbooks, not inside normal desired-state roles.

### Host-Local PKI Service Generations

Keep the PKI service name stable for normal certificate renewal and key
rotation. A clean target replacement may use `<service>-gN` only when the old
target-local key and lifecycle state are intentionally unavailable, finalized
signer history for the old service remains, and the implemented workflow cannot
replace that active history in place. Treat the unsuffixed service as generation
1, retain its inventory and history, never reuse a generation number, and derive
the next number from reviewed retained inventory. The public hostname, IP, and
certificate names do not change.

Do not use a suffix in a truly fresh PKI namespace that contains no signer state
for the service. Use the normal unsuffixed service name and treat recovery of the
CA hierarchy and trust as a new PKI epoch. A root private key alone is not a
complete signer backup; preserve or deliberately regenerate the root
certificate, intermediate authority, CA database, inventory, trust, and
transaction state.

## Generic Rebuild Flow

1. Prepare private inputs.

   Verify `../platform-private/config/<env>.ansible.env`, inventory, group vars,
   host vars, policy files, and outside-Git secrets are current.

2. Recreate infrastructure.

   Use `platform-infra` to create or replace the VM. Keep Ansible OS/service
   configuration out of `platform-infra`.

3. Authenticate the replacement host key independently and verify transport.
   On the workstation, substitute the reviewed host alias:

   ```bash
   make inventory ENV=dev
   make ping ENV=dev LIMIT=target-host
   ```

4. Select the [service procedure](operations/README.md) and review its check
   or plan. Some procedures require the entire cluster. A single-host limit
   cannot turn pristine-only staging into a recovery procedure.

5. Apply only the separately approved phases. Dev `site.yml` includes blocked
   monitoring and OpenBao staging; earlier plays can already have made changes.

6. Run focused validation.

   Use a service-specific smoke playbook when available. For bastion hosts,
   follow the [canonical validation steps](k8s-bastion.md#smoke-tests).

7. Perform service-specific restore if needed.

   Restore data only after the host baseline is correct. Use maintenance
   playbooks or service runbooks for restore validation.

## Kubernetes Bastion Rebuild

Use the [Kubernetes Bastion operator guide](k8s-bastion.md), including its
[recovery guidance](k8s-bastion.md#recovery-and-troubleshooting), for a fresh Rocky
host. Restore reviewed private account/key declarations and valid outside-Git
deployment credentials before enrollment. The focused access playbook does not
create Linux accounts; follow the guide's account-then-access sequence and real
user login checks. This is not a Kubernetes node conversion procedure.

## Kubernetes Nodes

Kubernetes node rebuild policy depends on node role.

Worker nodes are usually disposable:

1. Recreate VM.
2. Apply current node desired state.
3. Join the current cluster directly.
4. Validate node readiness.

Control-plane nodes are stateful and need a separate procedure for etcd,
certificates, and kubeadm state. Do not encode control-plane recovery into a
normal daily role.

## Migrations Are Not Rebuilds

Use `migrations/` for existing machines that must move through a live-state
transition, such as Kubernetes minor upgrades, storage moves, or token rotation.

A fresh VM should receive the current desired version directly when that is safe
for the service. Sequential upgrade history belongs in migration playbooks and
service runbooks, not in `playbooks/site.yml`.
