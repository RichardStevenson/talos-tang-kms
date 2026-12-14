FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS packages
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates clevis curl jose python3 python3-pip python3-protobuf util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY extension/requirements.txt /build/
RUN --mount=type=secret,id=build_ca,target=/etc/ssl/certs/ca-certificates.crt \
    python3 -m pip --isolated install --disable-pip-version-check --no-cache-dir --no-compile \
    --only-binary=:all: --require-hashes --target /build/wheels -r /build/requirements.txt
COPY extension/assemble-runtime.sh extension/curlrc /build/
RUN sh /build/assemble-runtime.sh

FROM packages AS service
COPY talos_tang_kms /service-root/usr/lib/python3/dist-packages/talos_tang_kms
RUN chmod -R a=rX /service-root/usr/lib/python3/dist-packages/talos_tang_kms \
    && chroot --userspec=65532:65532 /service-root /usr/bin/python3 -IB -m talos_tang_kms --help

FROM scratch AS runtime
COPY --from=service /service-root/ /
USER 65532:65532
ENTRYPOINT ["/usr/bin/python3", "-IB", "-m", "talos_tang_kms"]

FROM packages AS metadata
ARG VERSION=dev
COPY extension/manifest.yaml /manifest.template
RUN case "$VERSION" in ""|*[!a-zA-Z0-9._+-]*) exit 1;; esac \
    && sed "s/@VERSION@/$VERSION/" /manifest.template > /manifest.yaml

FROM scratch AS extension
COPY --from=metadata /manifest.yaml /manifest.yaml
COPY --chmod=0644 extension/service.yaml /rootfs/usr/local/etc/containers/talos-tang-kms.yaml
COPY --from=runtime / /rootfs/usr/local/lib/containers/talos-tang-kms/
