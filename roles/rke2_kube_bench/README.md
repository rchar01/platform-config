# RKE2 Kube-Bench

On-demand, node-native security configuration assessment through Ansible. Use
the fixed [preparation and assessment operations](../../docs/rke2-kube-bench.md)
over the whole cluster. The role has no dependencies, handlers, daemon, or
automatic inclusion in ordinary RKE2 convergence.

## Supported Inputs

- Linux x86_64, root execution, running RKE2 `v1.35.5+rke2r2`, standard RKE2 paths
  and native server/agent systemd launch arguments.
- Pinned kube-bench **0.16.0** and Rancher **security-scan v0.10.2** configuration,
  installed under `/opt/platform-kube-bench/0.16.0-rke2-cis-2.0-security-scan-0.10.2-v1`
  with eight required binary/configuration files and a protected `bin/kubelet`
  link to the verified native RKE2 executable.
- Explicit **`rke2-cis-2.0`**, matching RKE2 1.35's **CIS 2.0** guidance. Native
  control documents separately declare `cis-2.0`. A complete report is not compliance.
- `rke2_kube_bench_archive_url`: defaults to the exact upstream Linux AMD64
  release archive. Private inventory may select a credential-free HTTPS mirror
  serving identical bytes. SHA-256 and member hashes are fixed in the module.
- `rke2_kube_bench_config_archive_url`: defaults to the Rancher source archive at
  commit `2463e9f9e373c385c50ad4f4a254a0d7ad5149dd`; a reviewed credential-free
  HTTPS mirror must serve identical bytes. Its archive and seven selected members
  have independent fixed hashes. No Rancher runner or helper scripts are installed.

Source downloads occur on targets only during a missing installation, with system
CA trust, HTTPS-only redirects, no inherited proxy/authentication and a 60-second
deadline. Required host utilities are checked, never installed. The initial
prepare plan is offline and does not qualify archive reachability.

## Preparation

`tasks_from: validate` runs read-only prerequisites on every selected host before
`tasks_from: prepare` can write. Check mode predicts a missing installation
without downloading or writing. Normal prepare authenticates both archives and
each selected regular member before publishing an immutable directory. A single
reviewed byte-exact adapter for `1.2.11` handles `AlwaysPullImages` absence as WARN
while preserving native command errors; upstream and installed bytes are pinned.
See the [adapter and source pins](../../docs/rke2-kube-bench.md#reviewed-audit-adapter).
Exact replay is zero-change. Existing byte, either source-URL, file-set or
metadata drift is rejected without repair. Changing a mirror URL is drift too.
Validation and preparation expose only allowlisted rejection codes in failed task
names and operation summaries; see the [failure-code guide](../../docs/rke2-kube-bench.md#preparation-failure-codes).
Component discovery requires exact executable basenames among `ps -C` candidates,
so truncated-name collisions cannot replace or invalidate a present component.

The fixed launcher runs a fresh check, preparation, a second real preparation and
a final check. The latter two must report zero changes on every host. Exclude
concurrent preparation, RKE2 lifecycle operations and out-of-band file edits.
Existing CIS 1.9 installations require this preparation for the new bundle, which
is created alongside the retained `0.16.0` directory without replacing it. Assessment
requires the new bundle and never prepares, repairs or falls back to older state.

## Assessment

`tasks_from: assess` requires a normal invocation and an existing empty private
controller directory selected by `PLATFORM_CONFIG_KUBE_BENCH_REPORT_DIR`.
Assessment verifies installed bytes, actual RKE2 version, systemd/process
identity and required readable paths, then runs the pinned scanner with fixed
arguments, clean environment, bounded output and a 180-second deadline.

| Nodes | Native targets |
| --- | --- |
| Every server | `master,etcd,controlplane,node` — 97 controls |
| Every agent | `node` — 25 controls |
| First inventory server, additionally | `policies` — 34-control review checklist |

The eleven API-dependent policy audits `5.1.1`–`5.1.6` and `5.2.2`–`5.2.6`
are explicitly skipped, including upstream manual-marked `5.1.2`. Their native
results must be `INFO`; reports mark them `not_assessed`. The remaining 23 policy
controls are manual WARNs.
No API credentials are used. The scanner PATH starts with its own kubelet-only
directory, excluding the RKE2 client directory. The linked native executable's
protected runtime path, running process identity and exact downstream version
are verified before execution, preventing upstream's filesystem-wide executable
discovery. Visible `kubectl`/`oc` in the remaining system PATH and a Pod
service-account mount are rejected, since platform detection can query the API.

Each node publishes a `0600` JSON envelope on the controller. Raw findings are
suppressed from Ansible logs/diffs. Timeouts and execution failures produce a
sanitized error envelope when transport permits. Missing, duplicate, wrong-version
or incomplete controls and inconsistent totals fail validation. Native audit
execution-error reasons fail the assessment, retaining structurally complete
results privately for diagnosis. Only the exact native manual/skip reasons are
accepted as review items. `FAIL` findings
remain report-only; `WARN` and `INFO` never become passes.

Reports bind the bundle and Rancher revision/archive/adapter identity. The
summary records source and installed file hashes separately. Older benchmark
reports cannot be mixed into this assessment; establish a new CIS 2.0 baseline.
The launcher adds machine-readable and Markdown cluster summaries and fails if
any node or phase evidence is incomplete. Direct assessment playbook invocation
produces per-node files only; prefer the launcher for complete collection.

## Verification

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 360s \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_kube_bench.py \
  tests/python/test_rke2_kube_bench_report.py \
  tests/python/test_rke2_kube_bench_operations.py
```

An opt-in test downloads and authenticates both real releases, checks native flags
and YAML coverage, and runs all 131 controls against isolated synthetic host
observations in the disposable container. It reproduces the upstream
`AlwaysPullImages` absence error, qualifies the adapter's WARN/PASS and ps/grep
failure paths, verifies all eleven API skips, and injects a native audit failure:

```bash
PLATFORM_CONFIG_CONTAINER_PROFILE=test ./scripts/in-container timeout 300s \
  env PLATFORM_CONFIG_KUBE_BENCH_NATIVE_PROOF=1 \
  python -m pytest -n 0 -x --durations=10 \
  tests/python/test_rke2_kube_bench.py::test_pinned_native_release_policies_and_yaml_contract
```

`test_native_procps_comm_collision_requires_exact_controller` additionally uses
live disposable processes with `prctl` names and native procps to reproduce the
controller/Calico truncated-name collision through the real prerequisites. Run
it in a sanitized disposable Podman test container with `procps` installed; it
skips when `ps` is absent from the tooling image. The synthetic fixtures cover
both names together, collider-only/missing-controller rejection, the real Ansible
pre-write barrier, protected failure codes and the actual operation summary.

These tests cover the actual scanner, synthetic host observations and real Ansible
orchestration, not live SSH or scans of real RKE2 nodes. The profile inspects the
default kubelet file rather than merging all effective drop-ins, retains skipped
kubelet-file metadata checks and legacy CNI assumptions, and tests seccomp-default
presence rather than its boolean value. Review these limits and findings against the
[RKE2 CIS 2.0 assessment](https://docs.rke2.io/security/cis_self_assessment20).
Remediation, API-policy assessment and benchmark upgrades are separate changes.
