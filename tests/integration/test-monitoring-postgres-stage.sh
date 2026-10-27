#!/usr/bin/env bash
# Stopped-only native compatibility/blocker detection; never an activation gate.
set -euo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
DEV="${PLATFORM_POSTGRES_STAGE_TEST_IMAGE:-${PLATFORM_CONFIG_DEV_IMAGE:-platform-config-dev:latest}}"
IMAGE=codeberg.org/rch/postgres-patroni@sha256:d8146b724297381532a7f0b6dcaefd114de4350785e4ac493237ab3202c061d8
ROCKY=docker.io/rockylinux/rockylinux:10.1
FIXTURE=/src/tests/fixtures/monitoring-postgres/native_stage.py
WORK="$(mktemp -d "${TMPDIR:-/tmp}/monitoring-postgres-native.XXXXXXXX")"
NAME="pg-stage-${WORK##*.}"
CONTAINERS=()
cleanup() {
  local rc=$? name
  trap - EXIT INT TERM
  for name in "${CONTAINERS[@]}"; do
    timeout 15s podman rm -f --ignore "$name" >/dev/null 2>&1 || rc=1
  done
  # Keep private evidence (including synthetic credentials) for review, also on failure.
  printf 'Private native evidence: %s\n' "$WORK"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
run() {
  local suffix=$1 seconds=$2
  shift 2
  CONTAINERS+=("$NAME-$suffix")
  timeout --signal=TERM --kill-after=10s "${seconds}s" podman run --rm \
    --name "$NAME-$suffix" --pull=never --security-opt=label=disable \
    --security-opt=no-new-privileges "$@"
}
dev() {
  local suffix=$1
  shift
  run "$suffix" 60 --network=none --read-only --cap-drop=all --tmpfs /tmp \
    --env PYTHONDONTWRITEBYTECODE=1 --env ANSIBLE_CONFIG=/work/ansible.cfg \
    --env ANSIBLE_LOCAL_TEMP=/tmp/ansible-local --env ANSIBLE_REMOTE_TEMP=/tmp/ansible-remote \
    --volume "$ROOT:/src:ro" --volume "$WORK:/work:rw" \
    --workdir /work --entrypoint=/usr/local/bin/python3 "$DEV" "$FIXTURE" "$@"
}

timeout 15s podman image inspect "$IMAGE" >"$WORK/image.json"
timeout 15s podman image inspect "$DEV" >"$WORK/dev-image.json"
dev render render
dev before snapshot before

# Only synthetic paths are mounted. Both fixed database destinations are read-only.
native_mounts=(--volume "$ROOT:/src:ro" --volume "$WORK/input:/fixture:ro")
native_tmpfs=()
while IFS='=' read -r key value; do
  case "$key" in
    Tmpfs) native_tmpfs+=(--tmpfs "$value") ;;
    Volume)
      IFS=: read -r source destination _ <<<"$value"
      native_mounts+=(--volume "$WORK/input$source:$destination:ro") ;;
  esac
done <"$WORK/input/units/monitoring-postgres.container"
timeout 15s podman --version >"$WORK/tmpfs-probe.log"
run tmpfs-probe 20 --network=none --read-only --cap-drop=all --user=26:26 \
    "${native_mounts[@]}" "${native_tmpfs[@]}" --entrypoint=/opt/patroni/bin/python \
    "$IMAGE" "$FIXTURE" scratch >>"$WORK/tmpfs-probe.log" 2>&1
printf 'Runtime tmpfs mount and UID-26 write probe rc=0\n' >>"$WORK/tmpfs-probe.log"
run native 60 --network=none --read-only --cap-drop=all --user=26:26 --shm-size=128m \
  --env PYTHONDONTWRITEBYTECODE=1 --env MALLOC_ARENA_MAX=1 \
  --env-file "$WORK/input/etc/monitoring/postgres/credentials.env" \
  --add-host monitoring-1.example.invalid:127.0.0.1 \
  --add-host monitoring-2.example.invalid:127.0.0.1 \
  --add-host monitoring-3.example.invalid:127.0.0.1 \
  "${native_mounts[@]}" "${native_tmpfs[@]}" --entrypoint=/opt/patroni/bin/python \
  "$IMAGE" "$FIXTURE" native >"$WORK/native.log" 2>&1

# No systemd PID 1, daemon reload, generated-unit execution, or nested engine.
if run generator-probe 20 --network=none --read-only --entrypoint=/bin/sh "$DEV" \
    -c 'test -x /usr/libexec/podman/quadlet && command -v rpm && rpm -q rocky-release podman' \
    >"$WORK/generator-probe.log" 2>&1; then
  run quadlet 30 --network=none --read-only \
    --volume "$WORK/input/units:/units:ro" --env QUADLET_UNIT_DIRS=/units \
    --entrypoint=/bin/sh "$DEV" -ec \
    'rpm -q rocky-release podman; /usr/libexec/podman/quadlet --version; /usr/libexec/podman/quadlet --dryrun' \
    >"$WORK/quadlet.log" 2>&1
else
  ROCKY_ID="$(timeout 15s podman image inspect "$ROCKY" --format '{{.Id}}')"
  timeout 15s podman image inspect "$ROCKY_ID" >"$WORK/rocky-image.json"
  # The only networked step installs Podman in this disposable cached Rocky image.
  run quadlet 240 --volume "$WORK/input/units:/units:ro" \
    --env QUADLET_UNIT_DIRS=/units --entrypoint=/bin/bash "$ROCKY_ID" -ec \
    'rpm -q rocky-release; dnf -qy --setopt=install_weak_deps=False install podman; rpm -q rocky-release podman; /usr/libexec/podman/quadlet --version; /usr/libexec/podman/quadlet --dryrun' \
    >"$WORK/quadlet.log" 2>&1
fi
dev quadlet-check quadlet
dev after snapshot after
dev report report
