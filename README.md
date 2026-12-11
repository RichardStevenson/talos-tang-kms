# Talos Tang KMS

Use an existing Tang service for network-bound Talos disk encryption. This Talos system extension runs a small KMS adapter on each node at `grpc://127.0.0.1:405`. Talos generates the unlock secret. The adapter passes it to the distribution's Clevis Tang pin on the same machine and returns the standard compact Clevis JWE to Talos. At boot, Clevis recovers the secret locally with help from Tang. The adapter has no private wrapping key, key database or node enrolment list.

## Install

The `ghcr.io/richardstevenson/talos-tang-kms:v0.2.1` image is a Talos **system extension** for Linux amd64 and arm64. The release targets Talos v1.13.13 and v1.14.0 or later. Use the published image digest from the release for reproducible deployments. Include the extension in the initial boot media and the installed image, and retain it across upgrades. Use the Talos imager version matching the node. For example, the following builds an installer containing the extension:

```sh
mkdir -p _out
TALOS_VERSION=v1.13.13  # Set this to the version installed on the target.
docker run --rm -v "$PWD/_out:/out" "ghcr.io/siderolabs/imager:$TALOS_VERSION" installer \
  --arch amd64 --system-extension-image ghcr.io/richardstevenson/talos-tang-kms:v0.2.1
```

Publish the generated installer to the registry from which your nodes install. Make the following two public kernel arguments available on **every boot**, including the installed system, using your platform's boot asset or bootloader configuration. Replace the URL and signing thumbprint with your site's values. Obtain the SHA-256 signing thumbprint independently from your Tang administrator, e.g. via `tang-show-keys` on the server.

```text
talos-tang-kms.url=http://tang.boot.example
talos-tang-kms.thumbprint=<base64url-SHA-256-Tang-signing-thumbprint>
```

Use a stable Tang URL. The extension records it in the token and checks it on recovery. The URL and pin are public, but their integrity at enrolment matters. Protect the boot assets that supply them. With Secure Boot, include them in the signed boot configuration. For encrypted `STATE`, the network route and any DNS/certificate trust needed to reach Tang must already work before Talos can read its machine configuration from that volume. HTTPS uses the extension's CA bundle. HTTP with a trusted Tang signing pin supports native Tang on the boot network.

For a fresh volume, add the local endpoint to the Talos volume configuration:

```yaml
apiVersion: v1alpha1
kind: VolumeConfig
name: STATE
encryption:
  provider: luks2
  keys:
    - slot: 0
      kms:
        endpoint: grpc://127.0.0.1:405
```

For an already-encrypted volume, append a **free** slot to the existing keys list. Preserve every working slot until the new slot has been verified. For an existing plaintext worker or control-plane node, follow [Migrate plaintext nodes](docs/migrating-plaintext-nodes.md). [Talos extension services](https://docs.siderolabs.com/talos/v1.14/build-and-extend-talos/custom-images-and-development/extension-services) · [Talos disk encryption](https://docs.siderolabs.com/talos/v1.14/configure-your-talos-cluster/storage-and-disk-management/disk-encryption)

## What grants access

Possession of the disk token and access to the corresponding Tang exchange key through the Tang service suffices for recovery. A disk taken off that network remains locked through this slot. A copied disk brought onto the trusted network can be unlocked there. The Talos node UUID supplies no extra authorization. Protect the network scope and Tang exchange-key history as you would for ordinary Clevis clients.

The passphrase crosses the local loopback connection and stays on the node. Processes with control of the host or privileged access to its network namespace are trusted. Reserve port 405 for the extension, keep it privileged, and avoid exposing the listener through forwarding, a Service or a host-network proxy. The adapter requires the configured Tang signing pin for enrolment, accepts only Tang bindings for its configured endpoint, rejects HTTP redirects, and bounds request size, runtime and concurrency. A boot-time Tang outage prevents this slot from unlocking on that boot.

Talos stores the JWE in the `sealedData` field of its own `sideroKMS` LUKS2 token. After decoding that field from base64, ordinary `clevis decrypt` can recover the original binary secret. Talos base64-encodes those bytes to form its LUKS keyslot passphrase. A generic `clevis luks unlock` does not discover Talos's token automatically. Volume configurations using additional Talos key derivation, such as `lockToState`, also need their Talos-side inputs.

## Migrate from v0.1.x

The v0.1.x remote KMS and its keyring remain necessary for slots and backups made with that version. Replacing the old server image with the extension does not convert them.

1. Keep the existing KMS, Tang exchange keys, keyring backups and an independently verified recovery path available.
2. Install the new extension and boot arguments. Keep the old remote KMS endpoint on its original slot and append the loopback endpoint in a free slot. Let Talos enrol it and record the slot number.
3. Cold-boot a copy of the volume on an isolated recovery machine, with Tang reachable and the old KMS unavailable. Verify that the Talos log reports the **new slot number** for the encrypted volume. A boot through another slot does not verify the migration.
4. After verifying the new slot, retire the old slot on that volume. Preserve the old service version and backed-up keys for any offline disks, snapshots or header backups that still depend on them.

For Tang key rotation, keep the old exchange key available while re-enrolling and verifying replacement slots. Updating the signing pin controls future enrolments. It does not rewrite disk tokens.

## Build and test

```sh
go test -race ./...
go vet ./...
docker build --target runtime -t local/talos-tang-kms:test .
./integration/roundtrip.sh local/talos-tang-kms:test
docker build --target extension -t local/talos-tang-extension:test .
bash tests/talos-boot/run.sh local/talos-tang-extension:test
```

The integration fixture exercises real Tang, stock Clevis and a file-backed LUKS2 volume. The boot test uses a disposable amd64 QEMU VM and needs a Linux host with Docker, QEMU, cryptsetup and privileged loop-device access. Pushing a version tag, or merging a release commit to main with the exact subject `Release vX.Y.Z`, publishes the multi-architecture extension after both test jobs pass. The GitHub release records its image digest and tags the tested commit.
