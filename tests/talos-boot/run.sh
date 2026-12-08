#!/usr/bin/env bash
# Boot a disposable Talos metal disk with this extension and no fallback LUKS slots.
# Requires Linux/amd64, Docker, qemu-system-x86_64, qemu-img, cryptsetup, sudo and jq.
set -euo pipefail

image=${1:?supply the locally built Talos system extension image}
version=${TALOS_VERSION:-v1.14.7}
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
fixture="talos-coldboot-$$-$RANDOM"
vm_pid= http_pid= loop= registry_image=
cleanup() {
  result=$?
  if ((result)); then
    for log in "$work"/*.log; do
      [[ ! -f "$log" ]] || tail -80 "$log" >&2
    done
  fi
  if [[ -n "$vm_pid" ]]; then kill "$vm_pid" 2>/dev/null || true; wait "$vm_pid" 2>/dev/null || true; fi
  if [[ -n "$http_pid" ]]; then kill "$http_pid" 2>/dev/null || true; wait "$http_pid" 2>/dev/null || true; fi
  if [[ -n "$loop" ]]; then sudo losetup -d "$loop" || true; fi
  docker rm -f "$fixture" "$fixture-registry" >/dev/null 2>&1 || true
  if [[ -n "$registry_image" ]]; then docker image rm "$registry_image" >/dev/null || true; fi
  docker image rm "$fixture" >/dev/null 2>&1 || true
  sudo rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work/out"
docker build -f "$repo/integration/Dockerfile.tang" -t "$fixture" "$repo"
docker run -d --name "$fixture" -p 127.0.0.1::7500 "$fixture" >/dev/null
for _ in {1..30}; do
  if pin=$(docker exec "$fixture" jose jwk thp -a S256 -i /keys/signing.jwk 2>/dev/null); then break; fi
  sleep 1
done
[[ "$pin" =~ ^[A-Za-z0-9_-]{43}$ ]]
tang=$(docker port "$fixture" 7500/tcp)
python3 "$repo/tests/talos-boot/fixture.py" "$work" "${tang##*:}" >"$work/fixture.log" 2>&1 &
http_pid=$!
for _ in {1..100}; do [[ -s "$work/fixture-port" ]] && break; sleep 0.1; done
url="http://10.0.2.2:$(cat "$work/fixture-port")"

# The metal disk image contains boot assets; Talos discovers the empty STATE slot
# at first boot and provisions it from the HTTP config. The second VM gets no config.
docker run --rm --user "$(id -u):$(id -g)" -v "$work:/out" "ghcr.io/siderolabs/talosctl:$version" \
  gen config tang-test https://127.0.0.1:6443 --install-disk /dev/vda --output-dir /out --with-docs=false --with-examples=false
cat >> "$work/worker.yaml" <<'YAML'
---
apiVersion: v1alpha1
kind: VolumeConfig
name: STATE
encryption:
  provider: luks2
  keys:
    - slot: 0
      kms:
        endpoint: grpc://127.0.0.1:405
YAML
# Have imager pull the unchanged candidate image exactly as it would at deployment.
# A container export would inject Docker-specific files into the extension root.
docker run -d --name "$fixture-registry" -p 127.0.0.1::5000 registry:2.8.3 >/dev/null
registry=$(docker port "$fixture-registry" 5000/tcp)
curl -fsS --retry 20 --retry-connrefused --retry-delay 1 "http://$registry/v2/" >/dev/null
registry_image="$registry/talos-tang-kms:candidate"
docker tag "$image" "$registry_image"
docker push "$registry_image"
docker run -i --rm --privileged --network host -v /dev:/dev -v "$work/out:/out" \
  "ghcr.io/siderolabs/imager:$version" - <<YAML
baseProfileName: metal
arch: amd64
customization:
  extraKernelArgs:
    - console=ttyS0,115200
    - talos.dashboard.disabled=1
    - talos.config=$url/worker.yaml
    - talos-tang-kms.url=$url
    - talos-tang-kms.thumbprint=$pin
input:
  systemExtensions:
    - imageRef: $registry_image
      forceInsecure: true
output:
  kind: image
  outFormat: raw
  imageOptions:
    diskFormat: raw
    bootloader: grub
YAML
disk="$work/out/metal-amd64.raw"
sudo chown "$(id -u):$(id -g)" "$disk"
qemu-img resize -f raw "$disk" 12G
accel=(-accel tcg,thread=multi -cpu max)
if [[ -r /dev/kvm && -w /dev/kvm ]]; then accel=(-accel kvm -cpu host); fi
boot() {
  serial="$work/$1.log"
  qemu-system-x86_64 -machine q35 "${accel[@]}" -smp 2 -m 3072 -no-reboot -display none \
    -monitor "unix:$work/monitor,server=on,wait=off" -serial "file:$serial" \
    -uuid 2b5271fb-d426-4421-bdc3-b63e331af055 \
    -drive "if=virtio,format=raw,file=$disk" -nic user,model=virtio-net-pci -boot c &
  vm_pid=$!
}
await_log() {
  local path=$1 pattern=$2 end=$((SECONDS + 540))
  while ! grep -Eiq "$pattern" "$path" 2>/dev/null; do
    if ! kill -0 "$vm_pid" 2>/dev/null || ((SECONDS >= end)); then
      echo "VM failed to reach: $pattern" >&2
      return 1
    fi
    sleep 1
  done
}
stop_vm() {
  kill -TERM "$vm_pid"
  wait "$vm_pid" || true
  vm_pid=
}

boot enroll
await_log "$serial" 'machine configuration persisted to STATE'
# Request a guest shutdown so the persisted configuration reaches the backing disk.
python3 - "$work/monitor" <<'PY'
import socket, sys
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as monitor:
    monitor.connect(sys.argv[1])
    monitor.sendall(b"system_powerdown\n")
PY
for _ in {1..30}; do kill -0 "$vm_pid" 2>/dev/null || break; sleep 1; done
if kill -0 "$vm_pid" 2>/dev/null; then stop_vm; else wait "$vm_pid" || true; vm_pid=; fi
grep -Eq '"GET /adv/[^ ]+ HTTP/[^"]+" 200' "$work/fixture.log"

# Inspect this disk read-only. A successful second boot can now only use the Tang slot.
loop=$(sudo losetup --find --show --read-only --partscan "$disk")
sudo udevadm settle
state_dev=$(lsblk -nrpo NAME,PARTLABEL "$loop" | awk '$2 == "STATE" {print $1}')
[[ -b "$state_dev" ]]
sudo cryptsetup luksDump --dump-json-metadata "$state_dev" | jq -e '
  (.keyslots | keys == ["0"]) and
  (.tokens | keys == ["0"]) and
  (.tokens["0"].type == "sideroKMS") and
  (.tokens["0"].UserData.sealedData | @base64d | split(".") | length == 5)
' >/dev/null
sudo losetup -d "$loop"
loop=
rm "$work/worker.yaml"
touch "$work/tang-unavailable"
boot cold
await_log "$work/fixture.log" '"POST /rec/[^ ]+ HTTP/[^"]+" 503'
if grep -Fqi 'machine config loaded successfully' "$serial"; then
  echo 'The cold VM loaded config with Tang offline' >&2
  exit 1
fi
rm "$work/tang-unavailable"
await_log "$serial" 'machine config loaded successfully.*state'
await_log "$serial" 'opened encrypted device'
# Only consider requests made after the offline observation in this boot.
sed -n '/"POST \/rec\/.*" 503/,$p' "$work/fixture.log" | grep -E '"POST /rec/[^ ]+ HTTP/[^"]+" 200' >/dev/null
echo "Talos $version enrolled an encrypted STATE and recovered it on cold boot after Tang returned."
