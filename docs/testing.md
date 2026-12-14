# Verification and reproduction

The adapter has three independent compatibility checks. A Go client exercises the upstream Talos RPCs, stock Clevis reads the resulting binding, and an unmodified Talos kernel and userspace open real LUKS2 volumes in QEMU.

## Run locally

From the repository root on Linux with Python 3.11–3.13 and curl installed, run the fast tests without Docker or a Tang server.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[test]'
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python -m pytest -q
```

To exercise the packaged service, start Docker with BuildKit and install Go 1.26 for the independent [test client](../integration/smoke/main.go). The private test network uses temporary Tang keys and a disposable file-backed LUKS2 volume. The script checks a restart, direct stock Clevis recovery, loopback isolation, a wrong signer, an unavailable server and restoration of the original server.

```sh
docker build --target runtime -t local/talos-tang-kms:python .
bash integration/roundtrip.sh local/talos-tang-kms:python
```

For the amd64 boot smoke test use a disposable Linux runner with Docker, QEMU, qemu-img, cryptsetup, jq and sudo. The [harness](../tests/talos-boot/run.sh) uses a privileged imager and a loop device. Its automated scope is STATE. It builds an isolated guest, removes the bootstrap config before the second boot, and withholds Tang recovery before restoring it.

```sh
docker build --target extension --build-arg VERSION=python-dev \
  -t local/talos-tang-extension:python .
TALOS_VERSION=v1.13.13 bash tests/talos-boot/run.sh local/talos-tang-extension:python
```

## Recorded checks · 14 December 2026

The full boot rehearsal used [the initial Python implementation](https://github.com/RichardStevenson/talos-tang-kms/commit/27030f7f4376130dbe5db8dc235a14cdd99e6540019079ef231b5b5b7fa3891e). It extended the single-volume smoke procedure above to both STATE and EPHEMERAL. The [URL normalization fix](https://github.com/RichardStevenson/talos-tang-kms/commit/3204d158b831d4aad8f80ab158f76e5bf7310ccc4036086b9e1c764fc4986894) followed that rehearsal. The two builds used the same gRPC service and Clevis invocation code. The Go comparator was [v0.2.1](https://github.com/RichardStevenson/talos-tang-kms/commit/e7e53b52d422c59ccbe57ddde7a96363f786de3c17a3a41a8bfd3a966179b890).

| Check | Observation |
| --- | --- |
| Fast suite | 60 passed on the updated source, including URL normalization, transport limits, reserved recovery capacity, caller cancellation, broker deadlines, rejected token metadata, redirects, bounded output and error redaction. Ruff checks passed. |
| Packaged service | The unprivileged service read its protected curl policy on a read-only root. The file-backed round trip passed again on the updated image. A read-only container without network connectivity started successfully and exited with code 0 on SIGTERM. |
| Go ↔ Python | Each implementation unsealed the other’s bindings, with different node UUIDs. Stock Clevis also recovered the exact binary inputs, including a zero byte and a final newline. |
| Rotation | With the original exchange private key retained for recovery but hidden from new advertisements, the old bindings worked both ways. New bindings selected the new exchange key. |
| Failure and return | Using the wrong signing pin failed enrollment. Both live services returned UNAVAILABLE during a private-network disconnection and recovered when the same Tang endpoint returned. |
| Fresh enrollment | Each volume had exactly one slot (0), one `sideroKMS` token and its own compact JWE. The fixture recorded two advertisement and two recovery requests. |
| Cold boot with no bootstrap config | Talos stayed locked for 60.2 seconds after the first failed recovery. The fixture returned 21 HTTP 503 responses. Restoring Tang let the same running guest open both volumes in 24.6 seconds, without another advertisement. Offline cryptsetup inspection found the same sole slots and JWE hashes. |
| Go-enrolled disk | After replacing only EFI and BOOT with the Python image, both volumes opened from the existing slot 0. Talos loaded its config from STATE. Tang observed two recovery POSTs and zero advertisement requests. The original JWE hashes matched after shutdown. |
| Updated URL handling | The rebuilt image started with `HTTP://` in the boot argument, reopened the same Go-enrolled disk on a second cold boot and left both token hashes unchanged. The embedded source and generated files matched the updated commit byte for byte. |

See [redacted boot observations](boot-results.json) for the image identities, request counts and sealed-token hashes. The local test used Talos v1.13.13, amd64 BIOS/GRUB, QEMU with software emulation, Debian Clevis 20, José 14 and Tang 15. The amd64 Python extension occupied about 80 MB unpacked. The arm64 check used an emulated CPython 3.13 process and a loopback RPC with a test backend. Full arm64 boot, Secure Boot, Talos 1.14, production upgrades and an independent security audit remain unverified.

## Differences from the Go adapter

The Python port uses packaged curl for both HTTP operations. Go used its own HTTP transport for the advertisement. The eight-second operation budget is the same. Connection pooling, detailed transport errors and scheduling under overload can differ. Python enforces the eight-call limit at gRPC admission and the six-enrollment limit in the handler. It rejects non-ASCII URLs, invalid ports and duplicate JSON keys. The listener reports concise text logs, so adjust any filters expecting Go’s structured startup log.

The test host injected proxy settings into the standalone Clevis container. The integration script now keeps the fixture on a private network with a proxy exemption for its local DNS name. The extension always passes Clevis a minimal environment without proxy settings.

## Maintaining the API

The [schema](../talos_tang_kms/kms.proto) comes unmodified from [siderolabs/kms-client v0.2.0](https://github.com/siderolabs/kms-client/blob/296bf9a1085bd1a8dd06ba81b6969dddf196133c/api/kms/kms.proto) under [MPL 2.0](https://www.mozilla.org/MPL/2.0/). The checked-in generated modules avoid installing a compiler on the node. Regenerate only when updating the contract, using a separate Python 3.12 environment.

```sh
CODEGEN=$(mktemp -d)
python3.12 -m venv "$CODEGEN"
"$CODEGEN/bin/python" -m pip install grpcio-tools==1.62.3
"$CODEGEN/bin/python" -m grpc_tools.protoc -I. --python_out=. \
  --grpc_python_out=. talos_tang_kms/kms.proto
git diff --exit-code -- talos_tang_kms/kms_pb2*.py
```
