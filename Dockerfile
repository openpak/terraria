# syntax=docker/dockerfile:1
# OpenPak Terraria service: the cross-play relay (UDP 22950, game transport) and its internal HTTP surface (20260).
FROM --platform=$BUILDPLATFORM golang:1.26-alpine@sha256:d8fb4fff81351d1107e8cf6e1e542e556dcb78bb55e70631c65813e4a4e685dd AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false \
    -ldflags="-s -w -X main.version=${VERSION}" -o /out/terraria ./cmd/terraria

FROM gcr.io/distroless/static@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
COPY --from=build /out/terraria /terraria
USER nonroot:nonroot
EXPOSE 20260 22950/udp
HEALTHCHECK CMD ["/terraria", "healthcheck"]
ENTRYPOINT ["/terraria"]
