# Talos Tang KMS

A TLS gRPC service for Talos Linux disk encryption. Each enrolled node has its own access policy. Recovering a sealed passphrase needs **both** the KMS wrapping key and the corresponding Tang exchange key. The chart runs the service on Kubernetes; Tang is operated separately.

## How recovery works

Talos generates a 32-byte passphrase and calls the official Sidero `Seal` API. The service checks the peer against its node policy, binds the passphrase to Tang with the distribution's Clevis Tang pin, then encrypts that binding with AES-256-GCM. The authenticated data includes the format version, wrapping-key ID, and canonical node UUID. Talos stores the resulting opaque token in its LUKS metadata.

On `Unseal`, the service checks the calling node, authenticates the outer envelope, and only then contacts Tang. The inner binding uses an internal loopback relay. Every replica forwards only the expected Tang protocol routes to the configured upstream, rejects redirects, verifies HTTPS certificates when using HTTPS, and enforces time and size limits. The signing-key SHA-256 thumbprint is required for enrollment, including over HTTPS. A disk-header copy and network access to bare Tang alone cannot recover a passphrase from this format.

The service holds plaintext during an authorized RPC. Protect the running KMS, its Kubernetes namespace, and the wrapping key as sensitive infrastructure. Use separate keyrings for different clusters or tenants. Deploy the KMS and Tang on infrastructure that can come up independently of the disks they unlock.

## Deploy

1. Choose a boot-reachable TLS name and an independently obtained Tang signing-key thumbprint (raw base64url SHA-256). All replicas need access to the same Tang exchange-key history.
2. Create the TLS, keyring, and node-policy Secrets. Mount secret files or use your secret manager. For initial enrollment a keyring file can be generated on a trusted administrative machine with `openssl` and `jq`:

   ```sh
   (umask 077; openssl rand -base64 32 | jq -R '{active:"initial",keys:{initial:.}}' > keyring.json)
   ```

   Store a protected offline backup. A fresh installation must never silently generate a replacement key for an existing keyring.
3. Choose a node authentication mode. In **mTLS** mode the client needs a certificate from your client CA with the single URI SAN `urn:uuid:<canonical-lowercase-uuid>`. The UUID must also appear in `nodes.json`. The standalone executable defaults to this mode. **Peer IP** is the compatibility mode for stock Talos clients that only authenticate the server. The service compares the socket peer IP with a unique, explicitly enrolled address for the requested UUID. Use a trusted boot network with address anti-spoofing and preserved client source IP. If those conditions cannot hold, peer IP gives inadequate identity assurance. Proxies and NAT change the peer seen by the KMS. Forwarded headers are ignored.
4. Install using the chart's [configuration and deployment guide](charts/talos-tang-kms/README.md). It covers private registry pulls, network policy, CA bundles, Secrets, and service exposure. The two-replica chart exposes ClusterIP internally. Supply an independently boot-reachable path to that Service. Use a released image tag or digest.

A one-node peer-IP policy looks like this:

```json
{"nodes":{"94a0d93a-67cc-4868-ae18-12092ce15986":["192.0.2.8"]}}
```

In mTLS mode an empty address list is allowed for an enrolled certificate identity. For stock Talos, configure an explicit HTTPS endpoint. For example, the KMS entry **inside** a volume's encryption key list can look like:

```yaml
- slot: 1
  kms:
    endpoint: https://kms.boot.example:4050
```

Select an unused slot and keep an independent recovery slot during enrollment. Check the configuration schema for the Talos version you deploy. For STATE unlock, a CA installed by the machine configuration may itself be on the locked volume. Verify certificate trust from a cold boot. [Talos volume encryption reference](https://github.com/siderolabs/talos/blob/534ff5168f85300934198f5ae982f297c2c8047c/website/content/v1.15/reference/configuration/block/volumeconfig.md#kms-volumeconfigencryptionkeyskms)

## Recovery, migration, and rotation

- **Back up two key sets.** Preserve the KMS keyring and Tang exchange keys separately, along with their backups' access controls. Restore both in a disaster-recovery exercise. A copied header, a copied wrapping key and access to the original Tang authority together are sufficient for recovery outside the proxy.
- **Rotate wrapping keys in two rollouts.** Add a new key ID to every replica while retaining the old active ID, then switch the active ID on every replica. Use fresh random key material per ID. Keep retiring keys until dependent disks and recoverable backups have migrated. The random-nonce GCM construction requires fewer than 2³² seals per key across all replicas. Roll deployments after changing policy, credentials or keys; these files are loaded at startup.
- **Rotate Tang exchange keys with overlap.** Maintain recovery access to the old exchange key while enrolling new slots. A signing pin authenticates new advertisements. Changing it does not rewrite stored disk tokens. Before retiring the old key, test an independent boot using the new slot, with the old recovery path unavailable in an isolated rehearsal.
- **Existing disks.** This service uses a new versioned token format. Keep the legacy service and a working recovery slot while enrolling an additional slot backed by this service. Cold-boot and verify the new slot before retiring the old one. A replacement VM or motherboard may present a different UUID, which also requires planning for an alternate recovery slot. Never delete the only verified slot.
- **Size budget.** Each output token is capped at 4096 bytes before Talos encodes it. Actual LUKS metadata space is shared with other slots and tokens. Test your real partition layout, Tang advertisements and key count.

## Develop and release

The file-backed LUKS2 integration test requires Docker, Go, OpenSSL, and cryptsetup. It persists a token, restarts the KMS, and recovers a working passphrase through a new gRPC connection.

A Linux build requires the Go version specified by the workflow. The running service needs the packaged `clevis-encrypt-tang` and `clevis-decrypt-tang` commands. The runtime image includes their dependencies and trust store. Reserve loopback port 18465 per pod or process network namespace. Run one KMS process per namespace.

```sh
go test -race ./...
go vet ./...
helm lint charts/talos-tang-kms -f charts/talos-tang-kms/ci/values.yaml
docker build -t local/talos-tang-kms:test .
./integration/roundtrip.sh local/talos-tang-kms:test
```

GitHub Actions checks pull requests and main, and repeats the checks weekly. A version tag such as `v0.1.0` runs the verification job and publishes the release image to `ghcr.io/richardstevenson/talos-tang-kms` for Linux amd64 and arm64, with provenance and an SBOM. The publish job uses the repository's scoped GitHub token. Review dependency and base-image updates and release a new tag to deliver fixes. For installations pinning a digest, update the digest as part of the rollout.
