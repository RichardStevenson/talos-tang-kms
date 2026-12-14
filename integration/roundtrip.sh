#!/usr/bin/env bash
# Usage: integration/roundtrip.sh <locally built --target runtime image>
set -euo pipefail
image=${1:?supply a locally built runtime image}
tmp=$(mktemp -d)
name="kms-test-${RANDOM}-$$"
fixture="$name-fixture"
primary="$name-primary"
alternate="$name-alternate"
adapter="$name-adapter"
cleanup() {
  local rc=$?
  if (( rc != 0 )); then
    docker logs "$adapter" >&2 || true
    docker logs "$primary" >&2 || true
    docker logs "$alternate" >&2 || true
  fi
  docker rm -f "$adapter" "$primary" "$alternate" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  docker image rm "$fixture" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

CGO_ENABLED=0 GOOS=linux go build -o "$tmp/smoke" ./integration/smoke
docker build -f integration/Dockerfile.tang -t "$fixture" .
docker network create --internal "$name" >/dev/null
docker run -d --name "$primary" --network "$name" --network-alias tang "$fixture" >/dev/null
docker run -d --name "$alternate" --network "$name" "$fixture" >/dev/null

# Get each pin out of band from the respective server's local key store.
thumbprint() {
  local pin
  for _ in {1..30}; do
    if pin=$(docker exec "$1" jose jwk thp -a S256 -i /keys/signing.jwk 2>/dev/null); then
      [[ -n "$pin" ]] && printf '%s\n' "$pin" && return
    fi
    sleep 1
  done
  return 1
}
pin=$(thumbprint "$primary")
wrong_pin=$(thumbprint "$alternate")
[[ "$pin" != "$wrong_pin" ]]

start_adapter() {
  docker run -d --name "$adapter" --network "$name" --network-alias node \
    --read-only --shm-size=16m --cap-drop ALL \
    --sysctl net.ipv4.ip_unprivileged_port_start=0 --security-opt no-new-privileges \
    "$image" --tang-url=http://tang:7500 "--tang-thumbprint=$1" >/dev/null
}
smoke() {
  local network=$1
  shift
  # Stock Clevis needs Docker's private DNS even when the host injects proxy settings.
  docker run --rm --network "$network" --user 0:0 \
    -e no_proxy=tang,127.0.0.1 -e NO_PROXY=tang,127.0.0.1 \
    --volume "$tmp:/fixture" --entrypoint /fixture/smoke "$fixture" "$@"
}

start_adapter "$pin"
smoke "container:$adapter" enroll
docker restart "$adapter" >/dev/null
smoke "container:$adapter" verify
# A sibling on the same network can resolve the node but cannot dial its local KMS.
docker run --rm --network "$name" --entrypoint /bin/sh "$fixture" -ec \
  'getent ahostsv4 node >/dev/null; if socat -u /dev/null TCP:node:405,connect-timeout=2 2>/dev/null; then exit 1; fi'
docker rm -f "$adapter" >/dev/null

# Stock Clevis recovers directly in a different namespace with the adapter gone.
smoke "$name" stock
start_adapter "$wrong_pin"
smoke "container:$adapter" reject-seal
docker rm -f "$adapter" >/dev/null

start_adapter "$pin"
docker network disconnect "$name" "$primary"
smoke "container:$adapter" unavailable
docker network disconnect "$name" "$alternate"
docker network connect --alias tang "$name" "$alternate"
smoke "container:$adapter" unavailable
docker network disconnect "$name" "$alternate"
docker network connect --alias tang "$name" "$primary"
smoke "container:$adapter" verify
echo 'Verified persisted LUKS2 unlock, stock Clevis recovery, loopback isolation, signing pin and Tang availability'
