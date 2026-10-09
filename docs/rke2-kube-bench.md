# RKE2 Kube-Bench Assessment

Use these fixed operations for on-demand, report-only security configuration
checks of an existing RKE2 cluster. Execution is node-native through the external
Ansible controller; it needs no Helm release or privileged Kubernetes workload.

The initial implementation pins kube-bench **0.16.0**, Linux AMD64, and
**`rke2-cis-1.9`** against actual RKE2 **`v1.35.5+rke2r2`**. The benchmark is
supplemental: RKE2's matching guidance is **CIS 2.0**, which this scanner does not
implement. It is not a performance benchmark or a compliance certificate.

## Operations

Run inside the approved Ansible tooling container with private inventory and
strict SSH transport available. The output directory must be writable by its
controller user and retained outside Git. Paths below refer to that container.

```bash
scripts/platform-config-operation rke2-kube-bench-prepare-plan \
  --inventory /absolute/private/hosts.yml \
  --controller-vars /absolute/private/controller-vars.json

# Installs the scanner after repeating the read-only check.
scripts/platform-config-operation rke2-kube-bench-prepare \
  --inventory /absolute/private/hosts.yml \
  --controller-vars /absolute/private/controller-vars.json

# Use a new, existing, empty, current-owner 0700 directory for each assessment.
PLATFORM_CONFIG_KUBE_BENCH_REPORT_DIR=/absolute/private/reports/run-001 \
  scripts/platform-config-operation rke2-kube-bench-assess \
  --inventory /absolute/private/hosts.yml \
  --controller-vars /absolute/private/controller-vars.json
```

`--inventory` and `--controller-vars` are the only arguments. Controller JSON
uses the existing [transport-only schema](rke2-host-aliases.md#controller-json-schema),
validated and snapshotted before inventory execution. An owner-only `0600` JSON
file containing `{}` leaves SSH selection to the reviewed inventory. No node
selector, scanner arguments, benchmark override or remediation action is exposed.

Every operation selects the complete nonempty `rke2_cluster`, the exact union of
disjoint server and agent groups with at least one server. Full-scope guards run
also when the playbooks are invoked directly. Preparation validates all hosts
before any installation. Both paths are task-only and do not converge base RKE2.

| Route | Phases after inventory and connectivity |
| --- | --- |
| `rke2-kube-bench-prepare-plan` | Read-only preparation check; predicted installation changes are allowed. |
| `rke2-kube-bench-prepare` | Fresh check, prepare, real zero-change second prepare, zero-change post-check. |
| `rke2-kube-bench-assess` | Native assessment and private report publication; collection runs also on failure. |

Complete successful per-host evidence is required before advancing phases.
Assessment must be a normal invocation; it reads target configuration but writes
controller reports. A failed or missing node is never a successful assessment.

## Prerequisites and Source

Targets need root-capable existing Ansible access, the supported running RKE2
version, its standard paths/native process layout, and the host tools documented
in the [role](../roles/rke2_kube_bench/README.md). No new account, sudo rule,
package, service action or trust-store change is part of this workflow.

Component discovery filters `ps -C` candidates by the **exact basename of
`argv[0]`** and requires the requested component to be present. Linux's truncated
process name can make `kube-controller-manager` also select Calico's
`kube-controllers`; the latter neither invalidates a present controller nor
counts as the controller when it is absent. Prefix matches are not accepted.
Native command failures still fail validation.

First preparation downloads the exact 16,844,101-byte archive on each target:

```text
https://github.com/aquasecurity/kube-bench/releases/download/v0.16.0/kube-bench_0.16.0_linux_amd64.tar.gz
SHA-256: 82dbc7e598740dc9344d41f8ad0b8210d57c4c00bdb2c5f1d8a69a2b98baddcf
```

Private inventory may set `rke2_kube_bench_archive_url` to a reviewed
credential-free HTTPS mirror serving identical bytes. System CA trust must
already work. A plan does not download the archive or establish reachability.
Scanner binary and configuration hashes are checked on installation and every
assessment. A protected kubelet-only PATH entry points to the verified installed
and running RKE2 kubelet; filesystem-wide executable discovery is not used.
Retained drift fails without repair; there is no upgrade route.

### Preparation Failure Codes

Validation and preparation keep module output and diffs protected. A failure
publishes only a fixed code in the task name, for example
`Reject kube-bench validation: KUBERNETES_PROCESS_MISSING`. The same name appears
under **Observed failed tasks** in the operation summary, with the affected
host. Native stdout/stderr, command arguments, URLs and credential contents are
not included in the code. Assessment findings remain in private reports.

| Code category | Operator review |
| --- | --- |
| `KUBERNETES_PROCESS_MISSING` | Verify that every required component has an exact executable-basename match; a name-colliding process alone is insufficient. |
| `RKE2_NOT_RUNNING`, `RKE2_VERSION_UNSUPPORTED`, `KUBELET_VERSION_UNSUPPORTED` | Check the native unit state and pinned RKE2/downstream kubelet versions. |
| `RKE2_IDENTITY_INVALID`, `KUBELET_IDENTITY_INVALID` | Review the standard launch arguments, runtime links and running/installed executable identity. |
| `DEPENDENCY_MISSING`, `DEPENDENCY_UNREADABLE`, `MISSING_PATH` | Check required native tools and standard readable RKE2 files. `MISSING_PATH` is a coarse filesystem-error category. |
| `PERMISSION_DENIED`, `UNSAFE_METADATA` | Review access, ownership, modes and file/link metadata; the workflow does not repair unsafe state. |
| `NATIVE_COMMAND_FAILED` | Review target-local command availability, exit status, deadline or output-limit failures through a protected diagnostic session. |
| `UNSUPPORTED_PLATFORM`, `API_SOURCE_PRESENT` | Check root/Linux AMD64 execution and the required absence of API clients and Pod service-account sources. |
| `INVALID_INPUT`, `INVALID_SOURCE`, `SOURCE_DOWNLOAD_FAILED`, `ARCHIVE_INVALID` | Review inventory inputs, the credential-free HTTPS source, target trust/reachability and exact archive/member identity. Plans do not download. |
| `INSTALLATION_DRIFT` | Review retained scanner bytes, file set and source URL, or concurrent installation changes; do not treat this as an upgrade/repair route. |
| `VALIDATION_FAILED` | Unclassified failure or missing, unsupported or malformed module result code. Review protected execution diagnostics and the module/controller revision. |

Only fixed module conditions and coarse exception categories select public codes;
arbitrary exception text is never published. Both task entries require an explicit
`OK` result. A rejection in the all-host validation phase stops at the read-only
barrier, before installation on any host. Preparation retains its normal changed result,
real zero-change second apply and zero-change post-check requirements.

## Reports and Interpretation

The fresh directory contains one `<inventory-host>.json` per responding node,
plus `summary.json` and `summary.md`. Files are `0600`. The summary records node
coverage, actual versions, scanner/configuration pins, source revision/dirty
state, available CI identity and collection errors. It retains partial results
after failure. A report-only success means execution and coverage passed;
security findings may still be present.

- **PASS/FAIL:** the selected older check's result, requiring version-aware review.
- **WARN:** review required; not a pass.
- **INFO:** skipped/not applicable according to the scanner; not a pass.
- **Incomplete/error:** missing node, execution, parse, identity, coverage,
  phase-evidence or publication failure; the operation exits nonzero.

Native command errors also fail the assessment even when kube-bench encodes them
as a FAIL/WARN result and exits zero. Structurally complete error reports are
retained privately; they are not counted as complete node assessments.

Every node receives kubelet/node checks, and every server receives control-plane
and etcd checks. The first server also emits the policy review checklist. Four
API-dependent policy checks (`5.1.1`, `5.1.3`, `5.1.5`, `5.1.6`) are explicitly
`INFO`/`not_assessed`; this workflow makes no Kubernetes API policy queries.
Manual policy items and effective kubelet/CNI configuration need separate review.
Do not suppress findings or run the suggested remediation commands automatically.

Raw reports can reveal topology and configuration. Keep them in restricted
outside-Git storage or the private job artifacts. Ordinary job logs receive the
sanitized operation summary, not raw scanner results. Avoid concurrent scans,
preparation, upgrades, convergence and out-of-band configuration edits. Existing
CI writer locks are not a read/write mutex.

## GitLab and DEV Rollout

`platform-ci/templates/rke2-kube-bench.yml` provides two selections: prepare with
an automatic plan and manual installation, and a separate manual assessment.
Use the external operations Runner and a dedicated three-File SSH/source-CA
credential scope, with no deployment tokens or administrative kubeconfig.
Assessment retains fixed private artifacts for seven days with Developer access.
Validate the full expansion against the actual GitLab version before enabling it.

Publish reviewed immutable config/component revisions before adding a private
binding. Keep the new selectors isolated from older components' closed enums.
The DEV-specific binding and rollout procedure belongs in
`platform-private/docs/rke2-kube-bench.md`; other environment rollouts are separate.

See the [role verification commands](../roles/rke2_kube_bench/README.md#verification)
for offline tests and the opt-in real-release proof. Live source downloads,
SSH/sudo, complete node scans and report access still require DEV qualification.
