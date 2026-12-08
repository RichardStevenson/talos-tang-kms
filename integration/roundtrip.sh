#!/usr/bin/env bash
# Requires a locally built KMS image, Docker, Go, cryptsetup and OpenSSL.
set -euo pipefail

command -v cryptsetup >/dev/null || { echo "cryptsetup is required" >&2; exit 1; }
image=${1:?supply the locally built KMS image}
tmp=$(mktemp -d)
name="kms-test-${RANDOM}-$$"
node="d6660513-e005-4c98-a313-927b99ecf290"
cleanup() {
  local rc=$?
  if (( rc != 0 )); then
    docker logs "$name-kms" >&2 || true
    docker logs "$name-tang" >&2 || true
  fi
  docker rm -f "$name-kms" "$name-tang" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  docker image rm "$name-tang" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

docker build -f integration/Dockerfile.tang -t "$name-tang" .
docker network create "$name" >/dev/null
docker run -d --name "$name-tang" --network "$name" --network-alias tang "$name-tang" >/dev/null
# Read the fixture's public thumbprint directly from its local key store, independently of the HTTP advertisement.
for _ in {1..30}; do
  if thumbprint=$(docker exec "$name-tang" jose jwk thp -a S256 -i /keys/signing.jwk 2>/dev/null); then break; fi
  sleep 1
done
test -n "$thumbprint"

# Only the service's own credentials and policy are mounted into its container.
mkdir "$tmp/server" "$tmp/client"
openssl req -x509 -newkey rsa:2048 -noenc -keyout "$tmp/ca.key" -out "$tmp/ca.crt" -days 1 -subj /CN=kms-test-ca 2>/dev/null
for role in server client; do
  openssl req -new -newkey rsa:2048 -noenc -keyout "$tmp/$role/$role.key" -out "$tmp/$role.csr" -subj "/CN=kms-test-$role" 2>/dev/null
  if [[ "$role" == server ]]; then
    printf '%s\n' 'subjectAltName=IP:127.0.0.1' 'extendedKeyUsage=serverAuth' > "$tmp/$role.ext"
  else
    printf '%s\n' "subjectAltName=URI:urn:uuid:$node" 'extendedKeyUsage=clientAuth' > "$tmp/$role.ext"
  fi
  openssl x509 -req -in "$tmp/$role.csr" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -days 1 \
    -extfile "$tmp/$role.ext" -out "$tmp/$role/$role.crt" 2>/dev/null
  cp "$tmp/ca.crt" "$tmp/$role/"
done
printf '{"active":"one","keys":{"one":"%s"}}\n' "$(openssl rand -base64 32)" > "$tmp/server/keyring.json"
printf '{"nodes":{"%s":[]}}\n' "$node" > "$tmp/server/nodes.json"
chmod 755 "$tmp/server"
chmod 444 "$tmp/server"/*

docker run -d --name "$name-kms" --network "$name" -p 127.0.0.1::4050 \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m --cap-drop ALL --security-opt no-new-privileges \
  -v "$tmp/server:/conf:ro" "$image" --listen=:4050 \
  --tls-cert=/conf/server.crt --tls-key=/conf/server.key --client-ca=/conf/ca.crt \
  --nodes=/conf/nodes.json --keyring=/conf/keyring.json --tang-url=http://tang:7500 --tang-thumbprint="$thumbprint" >/dev/null
address=$(docker port "$name-kms" 4050/tcp)
go build -o "$tmp/smoke" ./integration/smoke
"$tmp/smoke" enroll "$address" "$tmp/client" "$node" "$tmp/volume.luks2"
docker restart "$name-kms" >/dev/null
# Rediscover the port after restarting a container with a dynamic host port.
address=$(docker port "$name-kms" 4050/tcp)
"$tmp/smoke" recover "$address" "$tmp/client" "$node" "$tmp/volume.luks2"
