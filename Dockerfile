FROM --platform=$BUILDPLATFORM golang:1.26.11-trixie@sha256:9d04cecbc3a5e9781700b86e19d52cb120f13a4bd201f5efb35de29e4c25ba1d AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath -buildvcs=false -o /out/talos-tang-kms ./cmd/talos-tang-kms

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates clevis curl jose \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /out/talos-tang-kms /usr/local/bin/talos-tang-kms
USER 65532:65532
EXPOSE 4050
ENTRYPOINT ["/usr/local/bin/talos-tang-kms"]
