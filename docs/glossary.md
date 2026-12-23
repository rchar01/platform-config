# Glossary

## Running Ansible

| Term | Meaning in this repository |
| --- | --- |
| Controller | The environment running Ansible. Inside Podman, paths and trust stores can differ from the workstation. |
| Managed host / target | A system selected from inventory. A delegated task runs on a different host. |
| Inventory alias | The host's Ansible name. Its SSH destination, OS hostname and TLS name may all differ. |
| Cohort | The complete set of hosts a procedure checks together. A single-node action can still require valid declarations for every member. |
| Admission / preflight | Checks required before the next phase. An observation can complete successfully with readiness false. |
| Check mode | Ansible predicts supported changes. It may read live systems and use temporary files. A syntax check only parses. |
| Convergence | Applying declared configuration to move an eligible system to the desired state. |
| Idempotence / replay | Repeating a supported action against matching state should report zero changes. One-shot actions can prohibit replay. |
| Post-check | A subsequent verification, often `--check --diff` with zero predicted changes required. A second real apply exercises a different path. |

## Service Lifecycle

| Term | Meaning in this repository |
| --- | --- |
| Pristine | No prior lifecycle state as defined by the service, including retained data or markers. Stopped alone is insufficient. |
| Staging | Preparing files or service configuration before activation. Exact allowed side effects depend on the procedure. |
| Bootstrap | The first authorized setup of a host or cluster. It can create lasting state. |
| Readiness gate | A declared or observed prerequisite. Check whether the guide requires a separate approval. |
| Handoff | A reviewed transfer between phases, often a new private revision declaring the confirmed service state. |
| Custody | Which identity or host controls a key, credential, file or service transition. |
| Receipt / journal | Protected evidence of a completed step or a transaction in progress. Preserve it for recovery. |
| Smoke test | A limited functional check. Some create workloads or retained artifacts. |
| Qualification | Evidence from the relevant environment that a specific behavior works. Record its limits. |

## Common Abbreviations

- **CA**, **PKI**, **mTLS**: certificate authority, public key infrastructure
  and TLS with both client and server certificate authentication.
- **VIP**, **VRRP**: a virtual IP and the redundancy protocol used to elect
  its owner. See [OpenBao edge](services/openbao/edge.md).
- **CNI**, **HCC**: Container Network Interface and RKE2's `HelmChartConfig`.
- **NEVRA**: RPM name, epoch, version, release and architecture.
- **Quadlet**: a Podman source file that systemd uses to generate service
  units. Publishing a file, generating a unit and starting it are distinct steps.
