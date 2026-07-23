FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
# BuildKit cache mounts keep Go's module + build caches across builds on the
# same host, so an update recompiles only what changed (~seconds) instead of
# the whole server from scratch (minutes on a 1-vCPU VPS). provision.sh sets
# DOCKER_BUILDKIT=1 for daemons where BuildKit isn't already the default.
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/hyperdrop-server .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /out/hyperdrop-server /usr/local/bin/hyperdrop-server
VOLUME /data
EXPOSE 80 443
ENTRYPOINT ["hyperdrop-server"]
