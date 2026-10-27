#!/usr/bin/env bash
# Opt-in native etcd helper -> generated offline signer -> immutable install.
# PLATFORM_TOOLS_TEST_SOURCE=/absolute/public/platform-tools \
# PLATFORM_PKI_INTEROP_TEST_IMAGE=sha256:<preloaded-config-test-image-id> \
#   bash tests/integration/test-monitoring-etcd-pki-interop.sh
set -euo pipefail

config_source="$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
tools_source="${PLATFORM_TOOLS_TEST_SOURCE:?select the reviewed public platform-tools source root}"
image="${PLATFORM_PKI_INTEROP_TEST_IMAGE:?select an immutable preloaded config test image}"
[[ $# == 0 && $tools_source == /* && -d $tools_source && ! -L $tools_source \
  && -f $tools_source/tests/pki/test_etcd_profile.py \
  && -f $tools_source/scripts/build-platform-pki-zipapp.py \
  && -x $tools_source/bin/platform-pki ]] || {
  printf '%s\n' 'Expected no arguments and an absolute platform-tools checkout with its generated PKI artifact' >&2
  exit 2
}
[[ $image =~ ^sha256:[0-9a-f]{64}$ || $image =~ ^[^[:space:]]+@sha256:[0-9a-f]{64}$ ]] || {
  printf '%s\n' 'PLATFORM_PKI_INTEROP_TEST_IMAGE must be an immutable image ID or digest reference' >&2
  exit 2
}
# Resolve locally before creating scratch; neither this lane nor its commands pull.
image_id="$(podman image inspect "$image" --format '{{.Id}}')"
image_id="${image_id#sha256:}"
[[ $image_id =~ ^[0-9a-f]{64}$ ]] || exit 2
image="sha256:$image_id"
run_dir="$(mktemp -d /tmp/platform-monitoring-etcd-interop.XXXXXXXX)"

cleanup() {
  local status=$? container_id=''
  trap - EXIT INT TERM
  if [[ -f $run_dir/container.cid && ! -L $run_dir/container.cid ]]; then
    IFS= read -r container_id < "$run_dir/container.cid" || true
    if [[ ! $container_id =~ ^[0-9a-f]{64}$ ]] \
      || ! timeout 15s podman rm --force --ignore "$container_id" >/dev/null 2>&1; then
      printf 'Cleanup unverified; retained invocation CID evidence: %s\n' "$run_dir" >&2
      exit 1
    fi
    rm -- "$run_dir/container.cid"
  fi
  rmdir -- "$run_dir"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# UID 0 is container/namespace root, with a distinct mapped transfer UID 10001.
# Sources stay read-only; all synthetic keys, authorities and target state live
# on the container's disposable /tmp tmpfs. No host environment is forwarded.
podman run --rm --cidfile "$run_dir/container.cid" --pull=never \
  --userns=keep-id --user 0:0 --security-opt=no-new-privileges \
  --network=none --http-proxy=false --read-only \
  --tmpfs /tmp:rw,exec,mode=1777 \
  --volume "$config_source:/workspace:ro" \
  --volume "$tools_source:/tools-source:ro" \
  --workdir /workspace "$image" \
  timeout --signal=TERM --kill-after=5s 240s \
  env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/tmp/etcd-interop-home \
  TMPDIR=/tmp PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/tools-source:/workspace \
  PLATFORM_PKI_ETCD_INTEROP=1 PLATFORM_TOOLS_TEST_SOURCE=/tools-source \
  "PLATFORM_PKI_INTEROP_TEST_IMAGE=$image" \
  sh -c 'umask 077; mkdir -m 700 "$HOME" && exec python3 -m pytest -n 0 -p no:cacheprovider -x -s --durations=5 tests/python/test_monitoring_etcd_pki_interop.py'
