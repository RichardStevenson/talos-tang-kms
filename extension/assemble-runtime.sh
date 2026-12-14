#!/bin/sh
set -eu

# The same private filesystem is shipped in the Talos extension and standalone
# runtime. Keep the distro Python standard library, protobuf, and hash-pinned grpcio.
root=/service-root
install -d "$root/usr/bin" "$root/usr/lib/python3" "$root/etc" "$root/dev" "$root/proc" "$root/sys" "$root/run"
ln -s usr/bin "$root/bin"
# Bash may use a temporary file for a large here-string. Talos supplies /dev/shm.
ln -s dev/shm "$root/tmp"
touch "$root/etc/hosts" "$root/etc/hostname" "$root/etc/resolv.conf"

for script in clevis-encrypt-tang clevis-decrypt-tang; do
    install -m 0755 "/usr/bin/$script" "$root/usr/bin/$script"
done

stdlib=$(python3 -IB -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')
cp -a "$stdlib" "$root/usr/lib/"
site=/usr/lib/python3/dist-packages
install -d "$root$site"
cp -a "$site"/google "$site"/protobuf-*.egg-info "$root$site/"
cp -a /build/wheels/. "$root$site/"
find "$root/usr/lib" -type d -name __pycache__ -prune -exec rm -rf {} +
python=$(readlink -f /usr/bin/python3)
ln -s "${python##*/}" "$root/usr/bin/python3"
for tool in /usr/bin/bash /usr/bin/cat /usr/bin/curl /usr/bin/jose /usr/bin/setpriv "$python"; do
    install -m 0755 "$tool" "$root/usr/bin/"
    ldd "$tool" >> /tmp/service-libraries
done
# Python extension modules, including grpc._cython.cygrpc, carry native
# dependencies of their own. ldd resolves their complete transitive closure.
find "$root/usr/lib" -type f -name '*.so' -exec ldd {} + >> /tmp/service-libraries
if grep -q 'not found' /tmp/service-libraries; then
    cat /tmp/service-libraries >&2
    exit 1
fi
awk '$2 == "=>" {print $3} $1 ~ /^\// && NF == 2 {print $1}' /tmp/service-libraries \
    | sort -u > /tmp/service-paths
while IFS= read -r path; do
    install -D -m 0755 "$path" "$root$path"
done < /tmp/service-paths

install -D -m 0644 /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/ca-certificates.crt"
install -D -m 0644 /etc/ssl/openssl.cnf "$root/etc/ssl/openssl.cnf"
install -D -m 0444 /build/curlrc "$root/usr/local/share/talos-tang-kms/curl/.curlrc"
cd /
find -L usr/share/doc -maxdepth 2 -name copyright -type f -exec cp --parents -t "$root" {} +

chroot "$root" /usr/bin/setpriv --version
chroot "$root" /usr/bin/curl --version
chroot "$root" /usr/bin/jose fmt -j '{}' -o-
chroot "$root" /usr/bin/clevis-encrypt-tang --summary
chroot --userspec=65532:65532 "$root" /usr/bin/python3 -IB -c '
import os
import grpc
from google import protobuf
from pathlib import Path
policy = Path("/usr/local/share/talos-tang-kms/curl/.curlrc")
assert policy.read_bytes() and not os.access(policy, os.W_OK)
'
