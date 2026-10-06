FROM golang:1.27-alpine AS build
# Built from the repository root (docker build -f server/Dockerfile .): the
# server imports the client core's pure packages through replace ../core.
WORKDIR /src/server
COPY core/go.mod core/go.sum /src/core/
COPY server/go.mod server/go.sum /src/server/
# BuildKit cache mounts keep Go's module + build caches across builds on the
# same host, so an update recompiles only what changed (~seconds) instead of
# the whole server from scratch (minutes on a 1-vCPU VPS).
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY core /src/core
COPY server /src/server
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/hyperdrop-server .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /out/hyperdrop-server /usr/local/bin/hyperdrop-server
VOLUME /data
EXPOSE 80 443
ENTRYPOINT ["hyperdrop-server"]
