#!/usr/bin/env bash
set -euo pipefail
umask 077

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
FIXTURE=/workspace/tests/fixtures/openbao/render.yml
IMAGE='ghcr.io/openbao/openbao@sha256:15e90b578c970ae57b596ed51295380cd54f93860fe36758f05b455d71aae0e0'
EXPECTED_DIGEST='sha256:15e90b578c970ae57b596ed51295380cd54f93860fe36758f05b455d71aae0e0'
DEV_IMAGE="${PLATFORM_CONFIG_DEV_IMAGE:-platform-config-dev:latest}"
OUTPUT_DIR=""

fail() {
  printf '%s\n' "$1" >&2
  exit 1
}

# Both images must already exist, before even creating the fixture workspace.
for tool in podman timeout openssl curl python3; do
  command -v "$tool" >/dev/null || fail "Missing prerequisite: ${tool}"
done
timeout 10s podman --version
printf 'Host runtime evidence only; target Podman 5.4.0 remains separately unqualified.\n'
timeout 15s podman image exists "$IMAGE" || fail "Preload the exact approved reference: ${IMAGE}"
image_digest="$(timeout 15s podman image inspect --format '{{.Digest}}' "$IMAGE")"
[[ "$image_digest" == "$EXPECTED_DIGEST" ]] || fail 'OpenBao image digest mismatch'
image_architecture="$(timeout 15s podman image inspect --format '{{.Architecture}}' "$IMAGE")"
[[ "$image_architecture" == amd64 ]] || fail 'OpenBao image architecture mismatch'
DEV_IMAGE="$(timeout 15s podman image inspect --format '{{.Id}}' "$DEV_IMAGE")"
[[ "$DEV_IMAGE" =~ ^(sha256:)?[a-f0-9]{64}$ ]] || fail 'Preload the development image first'

cleanup() {
  local status=$? cleanup_failed=0 cidfile cid exists_status
  trap - EXIT INT TERM
  if ((status != 0)) && [[ -s "$OUTPUT_DIR/containers/normal.cid" ]]; then
    cid="$(<"$OUTPUT_DIR/containers/normal.cid")"
    if [[ "$cid" =~ ^[a-f0-9]{64}$ ]] && timeout 5s podman container exists "$cid"; then
      printf 'Owned normal fixture failure diagnostics (synthetic inputs only):\n' >&2
      timeout --kill-after=2s 5s podman inspect \
        --format 'Status={{.State.Status}} ExitCode={{.State.ExitCode}} Error={{.State.Error}}' "$cid" >&2 \
        || printf 'Fixture state diagnostic failed\n' >&2
      timeout --kill-after=2s 5s podman logs --tail 30 "$cid" >&2 \
        || printf 'Fixture log diagnostic failed\n' >&2
    fi
  fi
  for cidfile in "$OUTPUT_DIR"/containers/*.cid; do
    [[ -e "$cidfile" ]] || continue
    cid="$(<"$cidfile")"
    if [[ ! "$cid" =~ ^[a-f0-9]{64}$ ]]; then
      cleanup_failed=1
      continue
    fi
    if timeout 15s podman container exists "$cid"; then
      timeout 20s podman rm --force --time 5 "$cid" >/dev/null 2>&1 || cleanup_failed=1
    else
      exists_status=$?
      [[ "$exists_status" == 1 ]] || cleanup_failed=1
    fi
  done
  if ((cleanup_failed == 0)); then
    timeout 15s podman unshare chown -R 0:0 "$OUTPUT_DIR" &&
      rm -rf -- "$OUTPUT_DIR" || cleanup_failed=1
  fi
  if ((cleanup_failed)); then
    printf 'Cleanup failed; protected fixture and ownership records retained: %s\n' "$OUTPUT_DIR" >&2
    ((status != 0)) || status=1
  elif ((status == 0)); then
    printf 'OpenBao 2.6.1 disposable TLS validation passed: clean stop=0; separate hard-cap=%s; cleanup complete.\n' "$HARD_CAP_EXIT_CODE"
    printf 'Synthetic tmpfs/sentinel evidence only; no VM state or actual SSH-loss qualification.\n'
  fi
  exit "$status"
}

git -C "$ROOT_DIR" check-ignore -q .ansible/openbao-image-test.probe \
  || fail 'Fixture scratch directory must be Git-ignored'
mkdir -p "${ROOT_DIR}/.ansible"
OUTPUT_DIR="$(mktemp -d "${ROOT_DIR}/.ansible/openbao-image-test.XXXXXXXX")"
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$OUTPUT_DIR/containers"
CONTAINER_OUTPUT_DIR="/workspace/${OUTPUT_DIR#"${ROOT_DIR}/"}"

# CID files survive launcher failure; no cleanup by guessed/reusable names.
run_container() {
  local scenario=$1 seconds=$2
  shift 2
  timeout --kill-after=5s "$((seconds + 20))s" podman run \
    --cidfile "$OUTPUT_DIR/containers/$scenario.cid" \
    --timeout "$seconds" --pull never --systemd=false --restart=no \
    --image-volume=ignore --cap-drop all --security-opt no-new-privileges "$@"
}

# Equivalent sanitized test-profile mounts, with a container-side cap that the
# general wrapper does not expose. No private inventory, home, agent or socket.
run_container render 120 --rm --network none --read-only --tmpfs /tmp \
  --userns keep-id --user "$(id -u):$(id -g)" --workdir /workspace \
  --env PLATFORM_CONFIG_CONTAINER_PROFILE=test --env HOME=/tmp \
  --env ANSIBLE_LOCAL_TEMP=/tmp/ansible-local --env ANSIBLE_REMOTE_TEMP=/tmp/ansible-remote \
  --env ANSIBLE_COLLECTIONS_PATH=/usr/share/ansible/collections \
  --env PYTHONDONTWRITEBYTECODE=1 \
  --volume "${ROOT_DIR}:/workspace:ro" \
  --volume "${OUTPUT_DIR}:${CONTAINER_OUTPUT_DIR}:rw" \
  "$DEV_IMAGE" ansible-playbook -i localhost, -c local "$FIXTURE" \
  --extra-vars "openbao_test_output_dir=${CONTAINER_OUTPUT_DIR}" \
  --extra-vars "openbao_test_validator_base_path=${OUTPUT_DIR}/openbao.hcl" \
  --extra-vars "openbao_test_validator_listener_path=${OUTPUT_DIR}/listener.hcl" >/dev/null

version_output="$(run_container version 20 --rm --network none --read-only "$IMAGE" version)"
[[ "$version_output" == 'OpenBao v2.6.1 '* ]] \
  || fail "OpenBao image version mismatch: ${version_output}"

identity_output="$(run_container identity 20 --rm --network none --read-only --entrypoint /usr/bin/id "$IMAGE" openbao)"
[[ "$identity_output" == 'uid=100(openbao) gid=1000(openbao)'* ]] \
  || fail "OpenBao image identity mismatch: ${identity_output}"

# Bound only the disposable rendered copy; leave the production validator alone.
# Its existing --rm/--pull never and complete native config assembly are retained.
python3 -I - "$OUTPUT_DIR" <<'PY'
import pathlib
import shlex
import sys
root = pathlib.Path(sys.argv[1])
path = root / 'validate-config'
text = path.read_text()
needle = '/usr/bin/podman run \\\n'
assert text.count(needle) == 1, 'native validator invocation changed'
replacement = ('timeout --kill-after=5s 50s /usr/bin/podman run '
               '--timeout 30 --systemd=false --restart=no --image-volume=ignore '
               '--cidfile ' + shlex.quote(str(root / 'containers')) +
               '/validate-${candidate_dir##*/}.cid \\\n')
path.write_text(text.replace(needle, replacement))
PY
export TMPDIR="$OUTPUT_DIR"
"${OUTPUT_DIR}/validate-config" listener "${OUTPUT_DIR}/listener.hcl"
"${OUTPUT_DIR}/validate-config" audit "${OUTPUT_DIR}/audit.hcl"

# Podman launcher exit codes and hard timeouts must not pass a negative HCL case.
reject_config() {
  local status=0
  "${OUTPUT_DIR}/validate-config" "$@" >/dev/null 2>&1 || status=$?
  [[ "$status" == 1 ]] || fail "Expected native config rejection, got exit ${status}"
}

cp "${OUTPUT_DIR}/audit.hcl" "${OUTPUT_DIR}/invalid-audit.hcl"
printf '\naudit "file" {\n' >> "${OUTPUT_DIR}/invalid-audit.hcl"
reject_config audit "${OUTPUT_DIR}/invalid-audit.hcl"

cp "${OUTPUT_DIR}/listener.hcl" "${OUTPUT_DIR}/invalid-listener.hcl"
printf '\nlistener "tcp" {\n' >> "${OUTPUT_DIR}/invalid-listener.hcl"
reject_config listener "${OUTPUT_DIR}/invalid-listener.hcl"

cp "${OUTPUT_DIR}/openbao.hcl" "${OUTPUT_DIR}/valid-openbao.hcl"
printf '\nstorage "raft" {\n' >> "${OUTPUT_DIR}/openbao.hcl"
reject_config listener "${OUTPUT_DIR}/listener.hcl"
mv "${OUTPUT_DIR}/valid-openbao.hcl" "${OUTPUT_DIR}/openbao.hcl"

cp "${OUTPUT_DIR}/openbao.hcl" "${OUTPUT_DIR}/invalid-openbao.hcl"
printf '\nstorage "raft" {\n' >> "${OUTPUT_DIR}/invalid-openbao.hcl"
reject_config base "${OUTPUT_DIR}/invalid-openbao.hcl"

REQUEST_ID=0123456789abcdef0123456789abcdef
RUNTIME_ROOT="${OUTPUT_DIR}/runtime"
CONFIG_ROOT="${RUNTIME_ROOT}/config"
VERSION_ROOT="${CONFIG_ROOT}/tls-versions/${REQUEST_ID}"
DATA_ROOT="${RUNTIME_ROOT}/synthetic-real-data-unmounted"
mkdir -p "$VERSION_ROOT" "$DATA_ROOT"
# This is a synthetic, deliberately unmounted stand-in, never real VM data.
printf 'synthetic real-data sentinel; must remain untouched\n' >"$DATA_ROOT/sentinel"
sha256sum "$DATA_ROOT/sentinel" >"$OUTPUT_DIR/sentinel.sha256"
for ca in ca wrong-ca; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 \
    -nodes -days 1 -subj "/CN=synthetic-openbao-${ca}" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
    -keyout "$RUNTIME_ROOT/$ca.key" -out "$RUNTIME_ROOT/$ca.crt" >/dev/null 2>&1
done
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes \
  -subj /CN=bao-image.internal.invalid -keyout "$VERSION_ROOT/tls.key" \
  -out "$RUNTIME_ROOT/leaf.csr" >/dev/null 2>&1
cat >"$RUNTIME_ROOT/leaf.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:bao-image.internal.invalid
EOF
openssl x509 -req -in "$RUNTIME_ROOT/leaf.csr" -CA "$RUNTIME_ROOT/ca.crt" \
  -CAkey "$RUNTIME_ROOT/ca.key" -set_serial 2 -days 1 -sha384 \
  -extfile "$RUNTIME_ROOT/leaf.ext" -out "$VERSION_ROOT/leaf.crt" >/dev/null 2>&1
cat "$VERSION_ROOT/leaf.crt" "$RUNTIME_ROOT/ca.crt" >"$VERSION_ROOT/fullchain.crt"
openssl verify -CAfile "$RUNTIME_ROOT/ca.crt" -purpose sslserver \
  -verify_hostname bao-image.internal.invalid "$VERSION_ROOT/leaf.crt" >/dev/null
sha256sum "$VERSION_ROOT/"* >"$OUTPUT_DIR/version.sha256"

# Tiny runtime-only config: no retry_join, audit paths, dev mode, init or unseal.
# UID 100 prepares its private Raft directory in disposable /tmp, not a production layout.
cat >"$CONFIG_ROOT/runtime.hcl" <<EOF
api_addr = "https://bao-image.internal.invalid:18200"
cluster_addr = "https://127.0.0.1:18201"
storage "raft" {
  path = "/tmp/raft"
  node_id = "disposable-image-test"
}
listener "tcp" {
  address = "0.0.0.0:18200"
  cluster_address = "0.0.0.0:18201"
  tls_cert_file = "/openbao/config/tls-versions/${REQUEST_ID}/fullchain.crt"
  tls_key_file = "/openbao/config/tls-versions/${REQUEST_ID}/tls.key"
  tls_min_version = "tls12"
  tls_disable_client_certs = true
}
EOF
chmod 0750 "$CONFIG_ROOT" "$CONFIG_ROOT/tls-versions" "$VERSION_ROOT"
chmod 0640 "$CONFIG_ROOT/runtime.hcl" "$VERSION_ROOT/"*
timeout 15s podman unshare chown -R 0:1000 "$CONFIG_ROOT"

run_container key-access 20 --rm \
  --network none \
  --read-only \
  --user 100:1000 \
  --entrypoint /bin/sh \
  --volume "${CONFIG_ROOT}:/material:ro,Z" \
  "$IMAGE" \
  -c "test -r /material/tls-versions/${REQUEST_ID}/tls.key && test ! -w /material" \
  || fail 'UID 100/GID 1000 could not read the mode 0640 host-local key through mode 0750 ancestors'

start_server() {
  local scenario=$1 seconds=$2 config=$3
  run_container "$scenario" "$seconds" --detach --publish 127.0.0.1::18200 \
    --read-only --read-only-tmpfs=false --user 100:1000 \
    --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777 \
    --entrypoint /bin/sh --volume "${config}:/openbao/config:ro,Z" \
    "$IMAGE" -ec 'umask 077; mkdir -m 0700 /tmp/raft; exec /usr/bin/bao server -config=/openbao/config/runtime.hcl' >/dev/null
  SERVER_ID="$(<"$OUTPUT_DIR/containers/$scenario.cid")"
}

start_server normal 180 "$CONFIG_ROOT"
timeout 15s podman inspect "$SERVER_ID" >"$OUTPUT_DIR/normal-inspect.json"
python3 -I - "$OUTPUT_DIR/normal-inspect.json" "$CONFIG_ROOT" <<'PY'
import json
import sys
c, = json.load(open(sys.argv[1]))
assert c['Config']['User'] == '100:1000'
assert c['HostConfig']['ReadonlyRootfs'] is True
assert c['HostConfig']['RestartPolicy']['Name'] in ('no', '')
binds = [m for m in c['Mounts'] if m['Type'] == 'bind']
assert len(binds) == 1
assert binds[0]['Source'] == sys.argv[2]
assert binds[0]['Destination'] == '/openbao/config' and binds[0]['RW'] is False
assert all(m['Type'] in ('bind', 'tmpfs') for m in c['Mounts'])
assert set(c['HostConfig']['Tmpfs']) == {'/tmp'}
opts = set(c['HostConfig']['Tmpfs']['/tmp'].split(','))
assert {'rw', 'nosuid', 'nodev', 'noexec', 'size=64m', 'mode=1777'} <= opts
ports = c['NetworkSettings']['Ports']['18200/tcp']
assert len(ports) == 1 and ports[0]['HostIp'] == '127.0.0.1'
PY
[[ "$(timeout 10s podman inspect --format '{{.State.Running}}' "$SERVER_ID")" == true ]] \
  || fail 'Normal fixture exited before published-port lookup'
HOST_PORT="$(timeout 10s podman port "$SERVER_ID" 18200/tcp)"
HOST_PORT="${HOST_PORT##*:}"
[[ "$HOST_PORT" =~ ^[0-9]+$ ]] || fail 'Invalid loopback published port'
curl_args=(--disable --noproxy '*' --proto '=https' --connect-timeout 1 --max-time 2 --silent)
health_code=000
for _ in {1..15}; do
  health_code="$(curl "${curl_args[@]}" \
    --cacert "${RUNTIME_ROOT}/ca.crt" \
    --resolve "bao-image.internal.invalid:${HOST_PORT}:127.0.0.1" \
    --output "${RUNTIME_ROOT}/health.json" \
    --write-out '%{http_code}' \
    "https://bao-image.internal.invalid:${HOST_PORT}/v1/sys/health" || true)"
  [[ "$health_code" == 501 ]] && break
  sleep 1
done
if [[ "$health_code" != 501 ]]; then
  fail "Pristine OpenBao health returned ${health_code}, expected 501"
fi
python3 -I - "$RUNTIME_ROOT" "$VERSION_ROOT" "$HOST_PORT" <<'PY'
import json
import pathlib
import socket
import ssl
import sys
root, version = map(pathlib.Path, sys.argv[1:3])
health = json.loads((root / 'health.json').read_text())
assert health['initialized'] is False and health['sealed'] is True
assert health['standby'] is True and health['version'] == '2.6.1'
ctx = ssl.create_default_context(cafile=str(root / 'ca.crt'))
with socket.create_connection(('127.0.0.1', int(sys.argv[3])), timeout=3) as sock:
    with ctx.wrap_socket(sock, server_hostname='bao-image.internal.invalid') as tls:
        assert tls.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(
            (version / 'leaf.crt').read_text())
PY
for negative in wrong-name wrong-ca; do
  hostname=bao-image.internal.invalid
  ca="$RUNTIME_ROOT/ca.crt"
  if [[ "$negative" == wrong-name ]]; then hostname=wrong.internal.invalid; else ca="$RUNTIME_ROOT/wrong-ca.crt"; fi
  rc=0
  curl "${curl_args[@]}" --cacert "$ca" --resolve "$hostname:$HOST_PORT:127.0.0.1" \
    --output /dev/null "https://$hostname:$HOST_PORT/v1/sys/health" || rc=$?
  [[ "$rc" == 60 ]] || fail "${negative} did not fail certificate verification (rc=${rc})"
done
# Actual nonempty Raft files plus the in-container mount table, not a host bind.
# Expand id/stat inside the container to observe the native-created directory.
# shellcheck disable=SC2016
timeout 10s podman exec "$SERVER_ID" /bin/sh -ec '
  test "$(id -u):$(id -g)" = 100:1000
  test "$(stat -c %u:%g:%a /tmp/raft)" = 100:1000:700
  test -s /tmp/raft/raft/raft.db
  grep -q " /tmp .* - tmpfs " /proc/self/mountinfo
'
[[ "$(timeout 10s podman inspect --format '{{.State.Running}}' "$SERVER_ID")" == true ]] \
  || fail 'Normal process expired before explicit stop'
timeout 20s podman stop --time 10 "$SERVER_ID" >/dev/null
[[ "$(timeout 10s podman inspect --format '{{.State.Running}} {{.State.ExitCode}} {{.State.OOMKilled}}' "$SERVER_ID")" == 'false 0 false' ]] \
  || fail 'Normal stop was not a clean exit (a hard timeout is not normal success)'
timeout 15s podman rm "$SERVER_ID" >/dev/null

# A different immutable config tree deliberately selects a mismatched P-384 key.
MISMATCH_ROOT="$RUNTIME_ROOT/mismatch"
cp -R --preserve=mode "$CONFIG_ROOT" "$MISMATCH_ROOT"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 \
  -out "$MISMATCH_ROOT/tls-versions/$REQUEST_ID/tls.key" >/dev/null 2>&1
chmod 0640 "$MISMATCH_ROOT/tls-versions/$REQUEST_ID/tls.key"
timeout 15s podman unshare chown -R 0:1000 "$MISMATCH_ROOT"
mismatch_failure() {
  timeout --kill-after=2s 5s podman logs --tail 30 "$SERVER_ID" >&2 \
    || printf 'Mismatch fixture log diagnostic failed\n' >&2
  fail "$1"
}
start_server mismatch 30 "$MISMATCH_ROOT"
timeout 20s podman wait "$SERVER_ID" >/dev/null \
  || mismatch_failure 'Mismatched-key fixture did not exit within the wait bound'
[[ "$(timeout 10s podman inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}}' "$SERVER_ID")" == '1 false' ]] \
  || mismatch_failure 'Mismatched key did not cause a native startup rejection'
timeout 10s podman logs "$SERVER_ID" >"$OUTPUT_DIR/mismatch.log" 2>&1 \
  || mismatch_failure 'Could not collect the mismatched-key fixture log'
grep -q 'private key does not match public key' "$OUTPUT_DIR/mismatch.log" \
  || mismatch_failure 'Startup rejection did not identify the key/certificate mismatch'
timeout 15s podman rm "$SERVER_ID" >/dev/null

# Separate hard-cap scenario: detached launcher has returned; no stop is sent.
# This exercises controller-CLI independence, not an actual SSH disconnect.
start_server hard-cap 15 "$CONFIG_ROOT"
[[ "$(timeout 10s podman inspect --format '{{.State.Running}}' "$SERVER_ID")" == true ]] \
  || fail 'Hard-cap fixture did not start'
HOST_PORT="$(timeout 5s podman port "$SERVER_ID" 18200/tcp)"
HOST_PORT="${HOST_PORT##*:}"
health_code=000
for _ in {1..4}; do
  health_code="$(curl "${curl_args[@]}" --cacert "$RUNTIME_ROOT/ca.crt" \
    --resolve "bao-image.internal.invalid:$HOST_PORT:127.0.0.1" \
    --output /dev/null --write-out '%{http_code}' \
    "https://bao-image.internal.invalid:$HOST_PORT/v1/sys/health" || true)"
  [[ "$health_code" == 501 ]] && break
  sleep 1
done
[[ "$health_code" == 501 ]] || fail 'Hard-cap fixture did not reach pristine TLS health'
timeout 25s podman wait "$SERVER_ID" >/dev/null
timeout 10s podman inspect "$SERVER_ID" >"$OUTPUT_DIR/hard-cap-inspect.json"
python3 -I - "$OUTPUT_DIR/hard-cap-inspect.json" "$OUTPUT_DIR/hard-cap-exit-code" <<'PY'
import datetime
import json
import pathlib
import sys
c, = json.load(open(sys.argv[1]))
s = c['State']
print('Hard-cap observed state: ' + json.dumps({key: s.get(key) for key in (
    'Status', 'Running', 'ExitCode', 'OOMKilled', 'Error', 'StartedAt', 'FinishedAt'
)}), flush=True)
if 'Timeout' in c['Config']:
    print('Hard-cap Config.Timeout: ' + json.dumps(c['Config']['Timeout']), flush=True)
    assert c['Config']['Timeout'] == 15
else:
    print('Hard-cap Config.Timeout not exposed by this inspect result', flush=True)
assert s['Status'] == 'exited' and s['Running'] is False
assert type(s['ExitCode']) is int and s['ExitCode'] != 0 and s['OOMKilled'] is False
elapsed = (datetime.datetime.fromisoformat(s['FinishedAt'].replace('Z', '+00:00')) -
           datetime.datetime.fromisoformat(s['StartedAt'].replace('Z', '+00:00'))).total_seconds()
print(f'Hard-cap observed duration: {elapsed:.6f}s', flush=True)
assert 14 <= elapsed <= 25, elapsed
pathlib.Path(sys.argv[2]).write_text(str(s['ExitCode']))
PY
HARD_CAP_EXIT_CODE="$(<"$OUTPUT_DIR/hard-cap-exit-code")"
timeout 15s podman rm "$SERVER_ID" >/dev/null
sha256sum --check --status "$OUTPUT_DIR/version.sha256" "$OUTPUT_DIR/sentinel.sha256" \
  || fail 'Versioned certificate bytes or synthetic unmounted sentinel changed'
