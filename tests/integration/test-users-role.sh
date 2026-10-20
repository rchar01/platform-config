#!/usr/bin/env bash
# Native users/authorized_key regression in a disposable, offline namespace-root container.
set -euo pipefail

source_root="$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"
image="${PLATFORM_CONFIG_DEV_IMAGE:-platform-config-dev:latest}"
[[ $# == 0 && $(podman info --format '{{.Host.Security.Rootless}}') == true ]] || exit 2
image_id="$(podman image inspect "$image" --format '{{.Id}}')"
image="sha256:${image_id#sha256:}"
run_dir="$(mktemp -d "${TMPDIR:-/tmp}/platform-users-test.XXXXXXXX")"

cleanup() {
  local status=$? cid=''
  trap - EXIT INT TERM
  if [[ -f $run_dir/container.cid ]]; then
    IFS= read -r cid < "$run_dir/container.cid" || true
    if [[ ! $cid =~ ^[0-9a-f]{64}$ ]] || ! timeout 15s podman rm --force --ignore "$cid" >/dev/null; then
      printf 'Container cleanup unverified; retained CID evidence: %s\n' "$run_dir" >&2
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

# Only the disposable container account database/homes are writable. No host
# credentials, private inventory, sockets or network are supplied.
podman run --rm --cidfile "$run_dir/container.cid" --pull=never \
  --userns=keep-id --user 0:0 --security-opt=no-new-privileges \
  --network=none --http-proxy=false \
  --volume "$source_root:/workspace:ro" --workdir /workspace "$image" \
  timeout --signal=TERM --kill-after=5s 240s \
  env -i PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp \
  ANSIBLE_COLLECTIONS_PATH=/usr/share/ansible/collections \
  PYTHONDONTWRITEBYTECODE=1 PLATFORM_USERS_ROLE_TEST=1 \
  python -m pytest -n 0 -p no:cacheprovider -x -q --durations=5 tests/python/test_users_role.py
