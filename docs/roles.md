# Role Catalog

Follow a role name to its README or, where there is no role guide, its task
entry point. Start with the [operation catalog](operations/README.md) to
choose an approved caller. Some playbooks call only specific tasks; invoking
the entire role can trigger additional dependencies or service changes.

Use public defaults for variable names and types. Keep environment values in
[private configuration](private-workflow.md). Pin software installed by roles.
For OS packages, use reviewed repositories, snapshots or version locks when
exact versions matter.

## Hosts and Storage

| Role | Responsibility |
| --- | --- |
| [`common`](../roles/common/README.md) | OS defaults, directories, DNF variable metadata, host aliases, log rotation and MOTD. |
| [`users`](../roles/users/README.md) | Inventory accounts, groups, sudo and authorized keys, including pruning managed access. |
| [`ssh`](../roles/ssh/README.md) | SSH server, service and managed configuration drop-ins. |
| [`chrony`](../roles/chrony/README.md) | Time synchronization service. |
| [`packages`](../roles/packages/README.md) | Additive base packages. |
| [`rocky_repository_policy`](../roles/rocky_repository_policy/README.md) | Read-only admission of configured package sources before package changes. |
| [`firewalld`](../roles/firewalld/README.md) | Daemon lifecycle and managed rules. Offline policy needs separate [enablement](firewalld.md). |
| [`root_lvm`](../roles/root_lvm/README.md) | Opt-in growth of an existing LVM root filesystem. |
| [`storage_volume`](../roles/storage_volume/README.md) | Persistent volume groups, logical volumes, filesystems and mounts. Check [disk selection](storage-check.md) first. |
| [`nfs_client`](../roles/nfs_client/README.md) | Inventory-managed NFS mounts. |
| [`container_runtime_kernel`](../roles/container_runtime_kernel/README.md) | Shared OverlayFS prerequisite and explicit kernel policy exception. |
| [`podman_registry_remaps`](../roles/podman_registry_remaps/README.md) | Rootful registry remaps, independent of service lifecycle. |
| [`podman_host`](../roles/podman_host/README.md) | Pinned Podman, version lock, storage, Quadlet directory and optional socket. |

## GitLab, Registry and Certificates

| Role | Responsibility |
| --- | --- |
| [`gitlab_ce`](../roles/gitlab_ce/tasks/main.yml) | Host-native Podman Quadlet, persistent GitLab CE data, HTTPS and SSH. See [homelab](operator-runbook.md#homelab-bring-up). |
| [`gitlab_runner`](../roles/gitlab_runner/README.md) | Runner manager and registration; shell by default or explicit Docker executor. |
| [`zot_registry`](../roles/zot_registry/README.md) | Zot storage, TLS, authentication, UI, service and firewall. |
| [`registry_ca_trust`](../roles/registry_ca_trust/README.md) | Reviewed, digest-pinned Rocky system CA anchor and trust refresh. |
| [`registry_client_tools`](../roles/registry_client_tools/README.md) | Pinned Helm client for OCI chart tests. Podman is separate. |
| [`pki_host_local_certificate`](../roles/pki_host_local_certificate/README.md) | Host-local request, signed response, activation or issue-only client staging depending on the adapter. |

## RKE2

| Role | Responsibility |
| --- | --- |
| [`rke2`](../roles/rke2/README.md) | Server and agent installation, networking, registry settings and kernel prerequisites. |
| [`rke2_kube_vip`](../roles/rke2_kube_vip/README.md) | API VIP, HelmChart and leader election. |
| [`rke2_gitlab_runner`](../roles/rke2_gitlab_runner/README.md) | Optional Kubernetes executor, namespace-scoped manager and token-free job identity. |
| [`rke2_gitlab_deployment_runners`](../roles/rke2_gitlab_deployment_runners/README.md) | Separate Apps and Platform acceptance profiles with RBAC, network and admission controls. |
| [`rke2_kyverno`](../roles/rke2_kyverno/README.md) | Standalone Kyverno controller installation and smoke. |
| [`rke2_kube_bench`](../roles/rke2_kube_bench/README.md) | Pinned node-native assessment tooling and separate report-only runs. |
| [`kong_ingress`](../roles/kong_ingress/README.md) | Optional Kong controller for classic Kubernetes Ingress. |
| [`haproxy_workload_lb`](../roles/haproxy_workload_lb/README.md) | External HTTP/HTTPS forwarding to worker NodePorts. |

## Bastion

| Role | Responsibility |
| --- | --- |
| [`bastion_host`](../roles/bastion_host/README.md) | Base packages and `/opt/platform` layout. |
| [`rocky_security_baseline`](../roles/rocky_security_baseline/tasks/) | [Bastion-only RPM baseline](k8s-bastion-security-baseline.md) and boot default; separate fresh and maintenance tasks. |
| [`k8s_bastion_access`](../roles/k8s_bastion_access/README.md) | Installs the vendored runtime, CLI tools, policy, login integration and timers. |
| [`bootstrap_token_issuer_staging`](../roles/bootstrap_token_issuer_staging/tasks/main.yml) | Isolated [issuer staging and rollback validation](bootstrap-token-issuer-staging.md). |

## OpenBao and Shared VIP

| Role | Responsibility |
| --- | --- |
| [`openbao`](../roles/openbao/README.md) | Pristine stopped service staging and dedicated guarded lifecycle tasks. |
| [`openbao_status`](../roles/openbao_status/README.md) | Read-only TLS, health, Raft and audit checks, including explicit SSH-local modes. |
| [`openbao_haproxy`](../roles/openbao_haproxy/README.md) | TCP passthrough, active backend checks, metrics and guarded frontend activation. |
| [`keepalived_vip`](../roles/keepalived_vip/README.md) | Unicast VRRP and local HAProxy tracking shared with monitoring. |
| [`openbao_kubernetes_auth`](../roles/openbao_kubernetes_auth/README.md) | Separate opt-in reconciliation of one Kubernetes authentication declaration. |

## Monitoring

Check the [support status](services/monitoring/README.md) before selecting a playbook.

| Role | Responsibility |
| --- | --- |
| [`monitoring_etcd`](../roles/monitoring_etcd/README.md) | Dedicated three-member etcd: prerequisite checks, staging and separate lifecycle paths. |
| [`monitoring_etcd_status`](../roles/monitoring_etcd_status/README.md) | Read-only markers, service, membership, leadership and mTLS checks. |
| [`monitoring_postgres`](../roles/monitoring_postgres/README.md) | Initial PostgreSQL/Patroni source and Quadlet staging only. |
| [`monitoring_haproxy`](../roles/monitoring_haproxy/README.md) | Native proxy, authenticated bundles, SELinux and firewall policy. |
| [`grafana_alloy`](../roles/grafana_alloy/README.md) | Host-native Alloy configuration and guarded process lifecycle. |
| [`platform_external_probe`](../roles/platform_external_probe/README.md) | Alloy observer inputs and detect-only checks, including a Garage write/read/delete canary. |
| [`node_exporter`](../roles/node_exporter/tasks/main.yml) | Host systemd service for VM metrics. |
| [`monitoring_stack`](../roles/monitoring_stack/tasks/main.yml) | Retired combined stack. Deployment is blocked. |
