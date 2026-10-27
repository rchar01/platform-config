#!/usr/bin/env bash
# Opt-in: immutable preloaded nested tooling image; no private mounts or image pulls.
set -euo pipefail
umask 077

root="$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
image="${PLATFORM_ETCD_VALIDATION_TEST_IMAGE:?select an immutable preloaded tooling image with the exact etcd image in its nested store}"
[[ $# == 0 && $image =~ ^sha256:[0-9a-f]{64}$ ]] || {
  printf '%s\n' 'Expected no arguments and a sha256 tooling image ID' >&2
  exit 2
}
[[ "$(timeout 15s podman info --format '{{.Host.Security.Rootless}}')" == true ]] || {
  printf '%s\n' 'This privileged nested proof is restricted to rootless outer Podman' >&2
  exit 2
}
timeout 15s podman image exists "$image"
work="$(mktemp -d "${TMPDIR:-/tmp/opencode}/etcd-image-proof.XXXXXXXX")"
owner="${work##*/}"
mounts=()
for source in \
  roles/monitoring_etcd/files/isolated-validate.py \
  roles/monitoring_etcd/files/stopped-stage.py \
  roles/monitoring_etcd/defaults/main.yml \
  roles/monitoring_etcd/vars/main.yml \
  roles/monitoring_etcd/templates/etcd.yml.j2 \
  roles/monitoring_etcd/templates/monitoring-etcd.container.j2 \
  roles/monitoring_etcd/templates/validate-config.sh.j2 \
  tests/fixtures/monitoring-etcd-validation/native.py; do
  [[ -f "$root/$source" && ! -L "$root/$source" ]] || exit 2
  mounts+=(--volume "$root/$source:/workspace/$source:ro")
done

cleanup() {
  local status=$? cid='' exists_status
  trap - EXIT INT TERM
  if [[ -f "$work/outer.cid" && ! -L "$work/outer.cid" ]]; then
    cid="$(<"$work/outer.cid")"
    if [[ ! $cid =~ ^[0-9a-f]{64}$ ]] || ! timeout 15s podman inspect \
      --format '{{index .Config.Labels "platform.etcd.image-proof"}}' "$cid" | grep -Fxq "$owner"; then
      printf 'Outer ownership is unverified; retained evidence: %s\n' "$work" >&2
      exit 1
    fi
    if ((status == 0)); then
      timeout 20s podman rm "$cid" > /dev/null || status=1
      if timeout 10s podman container exists "$cid"; then
        status=1
      else
        exists_status=$?
        [[ $exists_status == 1 ]] || status=1
      fi
    else
      printf 'Failed disposable outer container retained for review: %s\n' "$cid" >&2
    fi
  else
    printf 'Outer CID unavailable; retained invocation evidence: %s\n' "$work" >&2
    status=1
  fi
  printf 'Local proof log and CID record: %s\n' "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Privilege is confined to an unprivileged host user's disposable namespace.
# No host engine socket, private inventory, home, SSH agent or production data.
timeout --signal=TERM --kill-after=15s 375s podman run \
  --cidfile "$work/outer.cid" --label "platform.etcd.image-proof=$owner" \
  --pull=never --privileged --network=none --http-proxy=false --unsetenv-all \
  --systemd=false --restart=no --image-volume=ignore --timeout=360 --user=0:0 \
  --tmpfs /run:rw,exec,mode=0755 --tmpfs /tmp:rw,exec,mode=1777 \
  "${mounts[@]}" --workdir /workspace \
  --env PATH=/usr/sbin:/usr/bin:/sbin:/bin --env PYTHONDONTWRITEBYTECODE=1 --env HOME=/root \
  "$image" timeout --signal=TERM --kill-after=10s 330s \
  /usr/bin/python3 /workspace/tests/fixtures/monitoring-etcd-validation/native.py \
  2>&1 | tee "$work/proof.log"
