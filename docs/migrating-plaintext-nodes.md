# Encrypt an existing cluster's plaintext Talos nodes

Talos provisions LUKS2 on empty volumes. Applying a `VolumeConfig` to a populated plaintext filesystem does not encrypt the existing bytes. **Prefer rolling replacement onto fresh disks** so you can prove the new node unlocks and restore its data before retiring the old one. If you must reuse a disk, the second procedure explicitly erases the selected volumes. Both procedures use the existing cluster's configuration and secrets. [Talos v1.13 instructions](https://github.com/siderolabs/docs/blob/eb7bcd9146a1c1c295047b8cb8ce3626236d35bd/public/talos/v1.13/configure-your-talos-cluster/storage-and-disk-management/disk-encryption.mdx#L201-L250) · [Talos v1.14 instructions](https://github.com/siderolabs/docs/blob/eb7bcd9146a1c1c295047b8cb8ce3626236d35bd/public/talos/v1.14/configure-your-talos-cluster/storage-and-disk-management/disk-encryption.mdx#L203-L252)

## 1. Inventory one node and make a restorable backup

Use the `talosctl` matching the node. Set `NODE` to **one** existing Talos API IP, `KUBE_NODE` to its Kubernetes name, and `CP` to a healthy control-plane IP. Work in a fresh private directory. Use a trusted administrative kubeconfig and talosconfig for this cluster.

```sh
umask 077
talosctl -n "$NODE" version
talosctl -n "$NODE" get disks
talosctl -n "$NODE" get discoveredvolumes -o yaml
talosctl -n "$NODE" get volumestatus -o yaml
kubectl get pods -A --field-selector "spec.nodeName=$KUBE_NODE" -o wide
kubectl get pv -o wide
talosctl -n "$CP" etcd members
talosctl -n "$CP" etcd status
talosctl -n "$CP" etcd snapshot ./etcd-before-migration.snapshot
```

Match serial/WWID, device, partition labels and volume status to the intended machine. Identify which volumes hold etcd, local persistent volumes, hostPath data, emptyDir data and any storage-system replicas. Back up application data separately and test restoration. An etcd snapshot covers Kubernetes objects, not PV contents. Copy the node's complete, unredacted machine configuration, cluster secrets, credentials and restore instructions off the target. Account for any other encrypted volumes with `lockToState`: losing their STATE salt can strand them. Resolve pending/staged configuration changes before migration. Keep backups and retired plaintext media under the original data's access controls. [Talos disaster recovery](https://github.com/siderolabs/docs/blob/eb7bcd9146a1c1c295047b8cb8ce3626236d35bd/public/talos/v1.13/build-and-extend-talos/cluster-operations-and-maintenance/disaster-recovery.mdx) · [STATE salt](https://github.com/siderolabs/docs/blob/eb7bcd9146a1c1c295047b8cb8ce3626236d35bd/public/talos/v1.13/configure-your-talos-cluster/storage-and-disk-management/disk-encryption.mdx#L146-L152)

## 2. Prepare boot assets and the full machine configuration

1. Include the Python extension built using the [installation instructions](../README.md#install) in both the initial boot media and the installed image. Pin your Python image digest and preserve the node's other extensions, drivers and platform overlay. Set the matching custom installer in the node's full machine configuration using its existing install schema in step 3. Keep that installer and matching rescue media available outside this cluster.

2. Obtain the SHA-256 **signing** thumbprint independently from the Tang administrator. Provide these public arguments on every boot, with your values:

   ```text
   talos-tang-kms.url=http://tang.boot.example
   talos-tang-kms.thumbprint=<unpadded-base64url-SHA256-signing-thumbprint>
   ```

   For a UKI, set both under `customization.extraKernelArgs` in the imager profile for your initial and installed assets. Sign the resulting UKI when using Secure Boot. GRUB with `machine.install.grubUseUKICmdline: true` also reads the UKI command line. With a separate GRUB command line, merge both values into `machine.install.extraKernelArgs` while preserving existing arguments. Check the actual loader and effective command line. An argument on the installer ISO alone can disappear after installation. Arrange a route and hostname resolution using DHCP, platform networking, metal META or kernel settings available before STATE. With HTTPS the server certificate must validate with the helper's CA bundle. [Talos boot assets](https://github.com/siderolabs/docs/blob/eb7bcd9146a1c1c295047b8cb8ce3626236d35bd/public/talos/v1.13/platform-specific-installations/boot-assets.mdx) · [GRUB command line](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/internal/app/machined/pkg/runtime/v1alpha1/bootloader/grub/install.go#L215-L269)

3. Start with the full node-specific config from your protected source of truth, saved as `node-before.yaml`. When the running node is the source of truth, use authenticated Talos API access to export its active and persisted multi-document configs. In this private directory:

   ```sh
   talosctl -n "$NODE" get machineconfig v1alpha1 -o 'jsonpath={.spec}' > node-before.yaml
   talosctl -n "$NODE" get machineconfig persistent -o 'jsonpath={.spec}' > node-persisted.yaml
   test -s node-before.yaml && test -s node-persisted.yaml
   cmp node-before.yaml node-persisted.yaml
   ```

   If they differ, reconcile the intended changes first. Preserve the originals. Copy the chosen full config to `node-input.yaml` (for example, `cp node-before.yaml node-input.yaml`). Retain all machine and cluster documents, API endpoint, cluster CAs and role. For a replacement, edit that copy for a unique hostname/IP and its actual disk. Reuse an old identity or IP only after its old machine is offline and its memberships are retired. [Machine configuration resource and YAML encoding](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/pkg/machinery/resources/config/machine_config.go#L18-L49)

   Save **one** of the following patches as `install-image.yaml`, substituting **your custom installer** registry reference (prefer its digest). The GHCR extension image itself cannot install Talos. Match the patch to the install configuration already in `node-input.yaml`. For v1.13.13, or a v1.14 config that still uses `machine.install`, use:

   ```yaml
   machine:
     install:
       image: registry.example.org/talos/installer:v1.13.13-tang
   ```

   For GRUB using a separate command line only, add `extraKernelArgs` as a sibling of `image` in this legacy patch. Add the two site-specific arguments from step 2; keep other arguments in the base config. Remove stale duplicate Tang arguments from the input copy. For a UKI, build those values into the custom UKI instead.

   For a v1.14 configuration that already has `kind: UnattendedInstallConfig`, keep its existing `provisioning.diskSelector` and wipe policy. Build boot parameters into the UKI. Use the following installer-only patch. Talos rejects both install schemas in one config. [v1.14 install configuration](https://github.com/siderolabs/talos/blob/e3d06c54ff647f9d532478881b710e6d02f25853/pkg/machinery/config/types/runtime/unattended_install.go#L51-L96)

   ```yaml
   apiVersion: v1alpha1
   kind: UnattendedInstallConfig
   installer:
     image: registry.example.org/talos/installer:v1.14.8-tang
   ```

   Set `INSTALLER` in your shell to the same registry reference as `image`. Render a plaintext configuration with the required installer and the rest of the node settings preserved:

   ```sh
   talosctl machineconfig patch node-input.yaml --patch @install-image.yaml -o base.yaml
   talosctl validate --config base.yaml --mode metal
   ```

4. Save these as **two separate patch files**. Apply both for a fresh installation or a same-host rebuild of both plaintext volumes. If only one volume will be cleared, apply only its patch. For existing LUKS volumes follow the [slot migration instructions](../README.md#migrate-from-v01x) as applicable. The examples each enroll one independent secret in slot 0 and do not create a fallback slot.

   `state-tang.yaml`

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

   `ephemeral-tang.yaml`

   ```yaml
   apiVersion: v1alpha1
   kind: VolumeConfig
   name: EPHEMERAL
   encryption:
     provider: luks2
     keys:
       - slot: 0
         kms:
           endpoint: grpc://127.0.0.1:405
   ```

5. Render and validate locally. The following example targets metal. Use `--mode cloud` for a cloud config. Inspect the rendered file privately and confirm each intended volume has precisely the desired key list. Review any legacy `machine.systemDiskEncryption` settings, disk selectors and provisioning instructions for other disks.

   ```sh
   talosctl machineconfig patch base.yaml \
     --patch @state-tang.yaml --patch @ephemeral-tang.yaml -o node-encrypted.yaml
   talosctl validate --config node-encrypted.yaml --mode metal
   ```

   For **the same target** only, preview the full change on the accessible running node. This returns a diff and leaves the node untouched. It does not test the boot network or disk unlock.

   ```sh
   talosctl -n "$NODE" apply-config --mode=staged --dry-run -f node-encrypted.yaml
   ```

## 3A. Rolling replacement on empty disks

1. Rehearse a cold boot on disposable infrastructure with the intended image, bootloader, Tang and network settings. Create the replacement node on a **fresh** system disk. Ensure any attached data disks and install/provision selectors are deliberate. Boot the custom media. Set `NEW_NODE` to its maintenance API IP and record the maintenance server's TLS public-key (SPKI) fingerprint from its trusted console in `SERVER_FP`. Obtain this separately from the Tang signing thumbprint. Alternatively use your established authenticated platform provisioning path.
2. Supply the replacement's full validated configuration:

   ```sh
   talosctl -n "$NEW_NODE" apply-config --insecure \
     --cert-fingerprint "$SERVER_FP" -f node-encrypted.yaml
   ```

   Maintenance mode has no client authentication. Use an isolated provisioning network, the directly addressed target, and its verified server fingerprint before sending cluster secrets. Talos creates and enrolls the selected empty partitions. Follow section 4 on the replacement before retiring the old node. [Maintenance client options](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/cmd/talosctl/cmd/talos/apply-config.go#L96-L127)

3. **Worker.** Confirm spare capacity, storage replica health and the new node's readiness. Prepare or restore local PVs according to the storage driver's procedure and verify application data. Cordon and drain the old worker. Respect disruption budgets and resolve unmanaged pods, local data and failed evictions before continuing.

   ```sh
   kubectl cordon "$KUBE_NODE"
   kubectl drain "$KUBE_NODE" --ignore-daemonsets
   ```

4. **Control plane.** Join the replacement as a control-plane member of the **existing** cluster. A normal replacement never requires `talosctl bootstrap`. Check `etcd members` and run `etcd status` against every control-plane node. Confirm the new member has caught up, the API/load balancer routes to healthy nodes, and the remaining voting members maintain quorum across each membership change. Gracefully retire the old control-plane member through your cluster's removal procedure. Confirm its old member ID is gone before reusing its identity. Perform one replacement at a time. On a single-control-plane cluster, add healthy voting capacity first or schedule downtime with a tested etcd disaster-recovery procedure.
5. Verify workload availability and restore results before powering down and sanitizing the retired plaintext disk under your site's media policy. A filesystem format does not securely erase old data outside the new filesystem.

## 3B. Reuse the same host and erase selected volumes

A selective reset clears filesystem signatures and can drop partition entries. Old plaintext can remain elsewhere on the medium. For confidential data, use clean replacement storage or your approved media sanitization process. Account for snapshots and backups separately.

**The reset commands below destroy data. Choose exactly one case.** Proceed only after off-node backup and restore verification, draining workloads, confirming the target disk/labels, and verifying that you can provision the node again. A graceful reset also attempts to leave etcd on a control-plane node. Use an HA cluster with healthy quorum and a planned member rejoin, or choose replacement/disaster recovery. If etcd lives on a separate retained device, reconcile the old member's data and identity using the etcd replacement procedure before rejoining. Never run these as a rolling recipe on the only control-plane member. [Talos reset behavior and quorum](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/internal/app/machined/pkg/runtime/v1alpha1/v1alpha1_sequencer.go#L292-L337)

Boot from the installed system disk for a targeted reset. Boot from blank-install media with a whole-disk installation policy only when you intend to replace that entire disk. First boot the custom image **with the current plaintext volumes**. After testing on a spare node, review and apply only the installer/boot changes from `base.yaml` on this node, then upgrade using that same custom installer. Preserve existing extensions, boot arguments, firmware trust and storage access. If the dry-run rejects the change, resolve the diff before proceeding.

```sh
talosctl -n "$NODE" apply-config --mode=no-reboot --dry-run -f base.yaml
talosctl -n "$NODE" apply-config --mode=no-reboot -f base.yaml
talosctl -n "$NODE" upgrade --image "$INSTALLER"
```

Confirm the new image boots and both public settings are present:

```sh
talosctl -n "$NODE" get extensions
talosctl -n "$NODE" read /proc/cmdline
talosctl -n "$NODE" service ext-talos-tang-kms
```

- **Both STATE and EPHEMERAL.** Keep `node-encrypted.yaml` off-node. Wiping STATE loses the machine configuration, including any staged copy. Remove or replace stale automatic provisioning sources that would reapply the plaintext configuration. Once the old workloads have been evacuated and you can access the trusted maintenance console, invoke the explicitly scoped reset:

  ```sh
  talosctl -n "$NODE" reset --graceful=true --wipe-mode=system-disk \
    --system-labels-to-wipe STATE --system-labels-to-wipe EPHEMERAL --reboot=true
  ```

  At the trusted maintenance console, verify the same physical node and its new server fingerprint. Apply `node-encrypted.yaml` using the section 3A maintenance command with `NEW_NODE` set to this host's maintenance IP. If a trusted platform config automatically provisions it, supply the same full file there before reset. For a control-plane member, rejoin the healthy cluster and verify its membership.
- **Only EPHEMERAL.** Keep STATE and its existing configuration available. Render `node-ephemeral.yaml` with only the EPHEMERAL patch, validate it, and stage it. The next command erases EPHEMERAL, including anything under `/var` backed by that partition. Do not reboot between staging and this targeted reset.

  ```sh
  talosctl machineconfig patch base.yaml --patch @ephemeral-tang.yaml -o node-ephemeral.yaml
  talosctl validate --config node-ephemeral.yaml --mode metal
  talosctl -n "$NODE" apply-config --mode=staged -f node-ephemeral.yaml
  talosctl -n "$NODE" reset --graceful=true --wipe-mode=system-disk \
    --system-labels-to-wipe EPHEMERAL --reboot=true
  ```

- **Only STATE.** Preserve the effective configuration and credentials for EPHEMERAL and other retained volumes. Check recovery of any state-locked volumes first. For a control-plane node with retained etcd member data, prefer rolling replacement. Prepare `node-state.yaml` off-node. The explicitly scoped reset below erases STATE and its config. Read the new SPKI fingerprint from this machine's trusted maintenance console into `SERVER_FP` before the final command.

  ```sh
  talosctl machineconfig patch base.yaml --patch @state-tang.yaml -o node-state.yaml
  talosctl validate --config node-state.yaml --mode metal
  talosctl -n "$NODE" reset --graceful=true --wipe-mode=system-disk \
    --system-labels-to-wipe STATE --reboot=true
  ```

  ```sh
  talosctl -n "$NODE" apply-config --insecure --cert-fingerprint "$SERVER_FP" -f node-state.yaml
  ```

  Use the new maintenance IP if it changed. EPHEMERAL retains its original plaintext or encrypted format. [v1.13 source](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/internal/app/machined/pkg/controllers/block/internal/volumes/encrypt.go#L77-L104) · [v1.14 source](https://github.com/siderolabs/talos/blob/e3d06c54ff647f9d532478881b710e6d02f25853/internal/app/machined/pkg/controllers/block/internal/volumes/encrypt.go#L77-L104)

## 4. Prove recovery before proceeding

Set `CHECK_NODE` to the newly provisioned IP and `CHECK_KUBE_NODE` to its Kubernetes name. Use normal authenticated Talos access. Verify the helper and each volume selected for encryption:

```sh
talosctl -n "$CHECK_NODE" get extensions
talosctl -n "$CHECK_NODE" service ext-talos-tang-kms
talosctl -n "$CHECK_NODE" get volumestatus STATE -o yaml
talosctl -n "$CHECK_NODE" get volumestatus EPHEMERAL -o yaml
talosctl -n "$CHECK_NODE" dmesg
kubectl wait --for=condition=Ready "node/$CHECK_KUBE_NODE" --timeout=10m
```

For each migrated volume look for `phase: ready`, `encryptionProvider: luks2`, `encryptionSlot: 0`, and no encryption sync failures. Match the volume and slot in the boot logs. Power-cycle one node using the installed disk, without relying on the initial provisioning source, and repeat these checks. Verify Kubernetes readiness, application reads and writes, and control-plane membership as applicable. If the rebuilt node remains cordoned, run `kubectl uncordon "$CHECK_KUBE_NODE"` after these checks. Rehearse Tang unavailability and return on an isolated test node with the same single-slot policy. An unreachable Tang must leave the slot locked. Restore the intended boot path if recovery fails. Repeat on the next node only after the cluster and its storage have recovered. [Volume status fields](https://github.com/siderolabs/talos/blob/461066ef749fe216c89d950c457ff5349c951878/pkg/machinery/resources/block/volume_status.go#L44-L62)
