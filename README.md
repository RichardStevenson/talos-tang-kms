# Talos Tang KMS · Python

A node-local Talos system extension for unattended LUKS2 unlock. It implements the same gRPC API and disk format as [Go v0.2.1](https://github.com/RichardStevenson/talos-tang-kms/tree/v0.2.1). This branch contains the Python port. The published v0.2.1 image still contains Go.

**The secret stays on the node.** Talos generates 32 random bytes per slot and passes them over loopback. The adapter invokes the distribution’s Clevis Tang pin through a pipe. Tang only sees its normal advertisement request and blinded recovery exchange. The extension keeps no keyring, database, wrapping key or enrollment list.

[Install](#install) · [Switch from Go](#switch-from-go-v021) · [Migrate plaintext nodes](docs/migrating-plaintext-nodes.md) · [Test results and reproduction](docs/testing.md)

## Read the code

| File | Responsibility |
| --- | --- |
| [service.py](talos_tang_kms/service.py) | Implement Seal and Unseal, enforce limits and translate errors into gRPC status codes. |
| [tang.py](talos_tang_kms/tang.py) | Fetch a fresh signed advertisement, run Clevis and clean up its child processes. |
| [policy.py](talos_tang_kms/policy.py) | Validate the configured endpoint, signing thumbprint and untrusted JWE metadata. |
| [`__main__.py`](talos_tang_kms/__main__.py) | Read boot settings, bind IPv4 loopback and handle shutdown. |

Clevis and José perform the cryptography. The two generated protobuf modules implement the [Talos wire contract](talos_tang_kms/kms.proto). Go is used only by the independent integration test client.

## Install

1. Build the extension for your target architecture from this branch. The example uses an operator-controlled registry. Replace the example address. Record the resulting digest and use it to pin the image.

   ```sh
   EXT=registry.example.org/talos/tang-python
   docker buildx build --platform linux/amd64 --target extension \
     --build-arg VERSION=python-dev -t "$EXT:python-dev" --push .
   ```

2. Include the extension in your initial boot media, installed system and recovery media. Use the imager matching your Talos version. For an amd64 installer, set `EXT_REF` to the full extension reference including the digest.

   ```sh
   mkdir -p _out
   docker run --rm -v "$PWD/_out:/out" ghcr.io/siderolabs/imager:v1.13.13 installer \
     --arch amd64 --system-extension-image "${EXT_REF:?set a registry reference with digest}"
   ```

3. Provide both public arguments on **every boot**. Get the SHA-256 signing thumbprint independently from your Tang administrator, for example using `tang-show-keys` on the server. Protect the integrity of these settings with your boot chain.

   ```text
   talos-tang-kms.url=http://tang.boot.example
   talos-tang-kms.thumbprint=<unpadded-base64url-SHA256-signing-thumbprint>
   ```

   For encrypted STATE, routing, DNS and any HTTPS trust must work before the machine configuration can be read. HTTPS uses the extension’s CA bundle. When testing outside Talos, `--tang-url` and `--tang-thumbprint` override the corresponding boot arguments.

4. On a **fresh volume**, use the fixed local endpoint. Use another VolumeConfig document named EPHEMERAL to protect that volume too.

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

   Back up populated plaintext volumes first. [The migration guide](docs/migrating-plaintext-nodes.md) explains replacement and selective reset. Applying the YAML alone cannot convert an existing filesystem.

## Switch from Go v0.2.1

Start with a disposable copy of an encrypted node. Preserve the Talos KMS endpoint, slot numbers, Tang URL and original exchange keys. Replace the extension in the boot image, keeping exactly one adapter installed. Keep the known-good Go image for rollback. **No reset or new keyslot is needed for this switch.** Cold-boot the copy and verify the intended slot opened on every volume. Test a Tang outage and recovery before rollout.

The token is still `sideroKMS`. Its base64-encoded `UserData.sealedData` holds an unchanged compact Clevis JWE. The recovered bytes are base64-encoded by Talos to form the LUKS passphrase. Generic `clevis luks unlock` does not discover this outer token. Additional Talos derivation such as `lockToState` still needs its original inputs.

Remote v0.1.x slots depend on their original server and keyring. Keep those available until separate slots have been enrolled and proved, including for backups. The experimental native `sideroTang` token uses a different wrapper.

## Security and operations

- A token plus access to the corresponding Tang exchange key through Tang permits recovery. A node UUID provides no additional authorization. Protect disk headers, backups and access to the Tang network.
- The loopback RPC carries plaintext and has no client authentication. Treat processes with access to the host network namespace as trusted. Never forward port 405. The [service](extension/service.yaml) runs as UID/GID 65532 with only the low-port bind capability, and remains available for later volume operations.
- The configured signer is checked during enrollment. Recovery accepts only the configured endpoint and embedded-advertisement Tang profile. Retain old exchange private keys until all old tokens and relevant backups have been retired. Changing a signing pin alone cannot rewrap them.
- Each operation has an eight-second deadline. At most eight run concurrently, including at most six enrollments. The request secret must be exactly 32 bytes and the token at most 4 KiB. A Tang outage blocks this slot. No fallback is created. Retain a separately protected recovery plan.
- Secrets travel to Clevis on stdin. Helper stderr is discarded and RPC errors contain no backend diagnostics. Python cannot guarantee deterministic erasure of immutable byte strings or gRPC buffers. Protect live memory and crash dumps.
