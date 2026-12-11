#!/bin/sh
set -eu

# Install just the distribution's Tang pin scripts, their runtime tools and
# shared libraries. This tree is both the test container and the early-boot
# service filesystem, so integration exercises the binaries that will ship.
root=/service-root
install -d "$root/usr/bin" "$root/etc" "$root/dev" "$root/proc" "$root/sys" "$root/run"
ln -s usr/bin "$root/bin"
# Bash may use a temporary file for a large here-string. The service root is
# read-only; the container runtime supplies a writable /dev/shm.
ln -s dev/shm "$root/tmp"
touch "$root/etc/hosts" "$root/etc/hostname" "$root/etc/resolv.conf"
for script in clevis-encrypt-tang clevis-decrypt-tang; do
    install -m 0755 "/usr/bin/$script" "$root/usr/bin/$script"
done

for tool in bash cat curl jose setpriv; do
    install -m 0755 "/usr/bin/$tool" "$root/usr/bin/$tool"
    ldd "/usr/bin/$tool" >> /tmp/service-libraries
done
if grep -q 'not found' /tmp/service-libraries; then
    cat /tmp/service-libraries >&2
    exit 1
fi
# ldd prints either "name => /path (address)" or "/loader (address)".
awk '$2 == "=>" {print $3} $1 ~ /^\// {print $1}' /tmp/service-libraries \
    | sort -u > /tmp/service-paths
while IFS= read -r path; do
    install -D -m 0755 "$path" "$root$path"
done < /tmp/service-paths
install -D -m 0644 /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/ca-certificates.crt"
install -D -m 0644 /etc/ssl/openssl.cnf "$root/etc/ssl/openssl.cnf"
# install -D creates searchable parents. Only the policy file takes mode 0444.
install -D -m 0444 /curlrc "$root/usr/local/share/talos-tang-kms/curl/.curlrc"
cd /
find -L usr/share/doc -maxdepth 2 -name copyright -type f -exec cp --parents -t "$root" {} +

# Check the loader, linked libraries and script interpreter in the actual
# private rootfs, for each target architecture.
chroot "$root" /usr/bin/setpriv --version
chroot "$root" /usr/bin/curl --version
chroot "$root" /usr/bin/jose fmt -j '{}' -o-
chroot "$root" /usr/bin/clevis-encrypt-tang --summary
