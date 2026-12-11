FROM --platform=$BUILDPLATFORM golang:1.26.12-trixie@sha256:d4ca7b1da911392371dfaa6475e733b7a6426da36ab8d28ccc7b0899c8191cf9 AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath -buildvcs=false -o /out/talos-tang-kms ./cmd/talos-tang-kms

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS packages
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates clevis curl jose util-linux \
    && rm -rf /var/lib/apt/lists/*
COPY extension/assemble-runtime.sh /assemble-runtime.sh
COPY internal/tang/curlrc /curlrc
RUN /bin/sh /assemble-runtime.sh

FROM scratch AS runtime
COPY --from=packages /service-root/ /
COPY --from=builder /out/talos-tang-kms /usr/local/bin/talos-tang-kms
USER 65532:65532
# Check the assembled policy with the same credentials used by the service.
RUN ["/usr/bin/bash", "-ec", "policy=/usr/local/share/talos-tang-kms/curl/.curlrc; test ! -w \"$policy\" && cat \"$policy\" >/dev/null"]
ENTRYPOINT ["/usr/local/bin/talos-tang-kms"]

FROM builder AS metadata
ARG VERSION=dev
COPY extension/manifest.yaml /manifest.template
RUN case "$VERSION" in ""|*[!a-zA-Z0-9._+-]*) exit 1;; esac \
    && sed "s/@VERSION@/$VERSION/" /manifest.template > /manifest.yaml

FROM scratch AS extension
COPY --from=metadata /manifest.yaml /manifest.yaml
COPY extension/service.yaml /rootfs/usr/local/etc/containers/talos-tang-kms.yaml
COPY --from=runtime / /rootfs/usr/local/lib/containers/talos-tang-kms/
