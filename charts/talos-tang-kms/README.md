# Talos Tang KMS chart

Run the KMS on infrastructure available **before** its clients unlock their disks. For example, an independent management cluster can survive a complete shutdown of the encrypted cluster. The default two replicas prefer separate hosts. The scheduler may co-locate them if nodes or resources are scarce. Verify actual pod placement on independent hosts and keep the Tang server, its recovery keys, and the KMS keyring available in that failure scenario.

## Configure

Provide the following Kubernetes Secrets in the release namespace. Create them through your secret management workflow. Supply only their **names** to Helm. All replicas must have the same keyring and enrollment policy.

| Helm value | Required keys | Purpose |
| --- | --- | --- |
| `secrets.tls` | `tls.crt`, `tls.key` | Server certificate chain and private key. The certificate must cover the address clients dial and chain to a CA the booting nodes trust. |
| `secrets.keyring` | `keyring.json` | Application keyring. Back it up along with Tang's private keys. |
| `secrets.nodes` | `nodes.json` | Enrolled node UUIDs and their allowed peer IPs. |
| `secrets.clientCA` | `ca.crt` | Optional. Enables mutual TLS and requires enrolled client identities. |
| `secrets.tangCA` | `ca.crt` | Optional. Trusted root bundle for an HTTPS Tang endpoint. |

The keyring file has an `active` ID and a `keys` map. Each value is padded standard base64 encoding of **32 random bytes**. Keep existing keys available while any disk still depends on them. The node policy file has this shape:

```json
{"nodes":{"94a0d93a-67cc-4868-ae18-12092ce15986":["192.0.2.8"]}}
```

With server TLS and no client CA, the chart explicitly selects the `peer-ip` mode. In this mode, authorization relies on the **actual TCP peer IP** matching the enrolled UUID. Assign each node a unique stable IP. Prevent address spoofing on the boot network. Load balancers, node SNAT, or sidecars can hide the node IP. A Kubernetes NetworkPolicy cannot restore it. Ensure the source address is preserved across the full path. Enrolling a shared proxy address would erase the per-node boundary. Setting `secrets.clientCA` selects the `mtls` mode. With mutual TLS, the client certificate must carry a URI SAN of the form `urn:uuid:<enrolled-uuid>`; an empty IP list allows that enrolled identity from any address admitted by the network policy. Check that the boot client can present a certificate before enabling this mode.

Create a deployment values file with the real Tang URL, independently verified SHA-256 signing-key thumbprint, and network destinations. The following example uses reserved addresses. Replace the placeholder thumbprint with the base64url value without padding.

```yaml
tang:
  url: https://tang.example.internal:8443
  thumbprint: "<trusted SHA-256 signing-key thumbprint>"
networkPolicy:
  clientCIDRs: ["192.0.2.8/32"]
  tangCIDRs: ["198.51.100.7/32"]
  dns:
    enabled: true
secrets:
  tangCA: kms-tang-ca
```

The NetworkPolicy always selects the KMS pods. Empty CIDR lists grant no client or Tang access through this policy. DNS is off by default. When enabled, it allows TCP/UDP port 53 to the selected DNS pods and any explicit resolver CIDRs. Adapt `dns.namespace`, `dns.podSelector`, and `dns.resolverCIDRs` to your cluster. For a NodeLocal DNSCache, check how your CNI handles node-local traffic. The Tang rule permits only the port in its URL (80/443 when omitted). Use a CNI that enforces NetworkPolicy. Check how it treats node-originated traffic, Service address translation, and any other policies selecting these pods, since Kubernetes combines their grants.

## Install and verify

The chart defaults to `ghcr.io/richardstevenson/talos-tang-kms:v0.1.0`. Use `image.digest` to pin a published release digest. For private GHCR packages, provide an existing `kubernetes.io/dockerconfigjson` Secret with read access to the package in the release namespace. Reference its name in your deployment values:

```yaml
imagePullSecrets:
  - name: ghcr-pull
```

```sh
helm upgrade --install talos-tang-kms ./charts/talos-tang-kms \
  --namespace disk-unlock --create-namespace --values site-values.yaml --wait
```

The chart exposes only the TLS gRPC port 4050 via ClusterIP. For clients outside the management cluster, provision a boot-reachable endpoint with transparent TCP forwarding that preserves the required peer identity. The TCP probes check that the listener accepts connections. Verify the full path with a disposable Talos node: seal, cold boot, and confirm disk unlock, including a test with one KMS replica unavailable. Keep an independently tested recovery path.

After changing mounted credentials or enrollment files, roll the Deployment and verify the new replicas. For key rotation, first distribute the new key to every replica while the previous key stays active, then switch the active ID. Retain the old key until all dependent disk tokens are migrated. Keep the deployment in a namespace with restricted access to Secrets, Pod creation, and exec.
