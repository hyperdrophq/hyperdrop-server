#!/bin/sh
# HyperDrop server provisioner. Runs as root on the target VPS. Idempotent:
# safe to re-run for redeploys and upgrades (data lives in the
# hyperdrop-data volume and survives).
#
# Inputs (env):
#   HYPERDROP_TOKEN       required — bearer token for the API
#   HYPERDROP_IP          optional — public IPv4; enables HTTPS via LE IP cert
#   HYPERDROP_ACME_EMAIL  optional — ACME account email
#   HYPERDROP_ACME_CA     optional — ACME directory override (staging/tests)
#
# Expects the server source at /tmp/hyperdrop-server-src.tar.gz (uploaded by
# the client before running this script).
#
# Progress protocol (parsed by the HyperDrop apps):
#   HYPERDROP-STEP:<n>:<label>   step <n> starting
#   HYPERDROP-DONE               success
#   HYPERDROP-FAIL:<label>       failure (also exits non-zero)

set -eu

SRC_TARBALL=/tmp/hyperdrop-server-src.tar.gz
SRC_DIR=/opt/hyperdrop/src
IMAGE=hyperdrop-server:latest
CONTAINER=hyperdrop
VOLUME=hyperdrop-data

fail() {
    echo "HYPERDROP-FAIL:$1" >&2
    exit 1
}

[ "$(id -u)" = "0" ] || fail "must run as root"
[ -n "${HYPERDROP_TOKEN:-}" ] || fail "HYPERDROP_TOKEN not set"
[ -f "$SRC_TARBALL" ] || fail "source tarball missing at $SRC_TARBALL"

echo "HYPERDROP-STEP:1:docker"
if ! command -v docker >/dev/null 2>&1; then
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL https://get.docker.com | sh || fail "docker install"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO- https://get.docker.com | sh || fail "docker install"
    else
        fail "need curl or wget to install docker"
    fi
fi
docker info >/dev/null 2>&1 || fail "docker daemon not running"

echo "HYPERDROP-STEP:2:extract"
rm -rf "$SRC_DIR"
mkdir -p "$SRC_DIR"
tar -xzf "$SRC_TARBALL" -C "$SRC_DIR" || fail "extract source"

echo "HYPERDROP-STEP:3:build"
docker build -t "$IMAGE" "$SRC_DIR" || fail "docker build"

echo "HYPERDROP-STEP:4:volume"
docker volume create "$VOLUME" >/dev/null || fail "docker volume"

echo "HYPERDROP-STEP:5:run"
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$CONTAINER" --restart unless-stopped \
    -p 80:80 -p 443:443 \
    -v "$VOLUME":/data \
    -e HYPERDROP_TOKEN="$HYPERDROP_TOKEN" \
    -e HYPERDROP_IP="${HYPERDROP_IP:-}" \
    -e HYPERDROP_ACME_EMAIL="${HYPERDROP_ACME_EMAIL:-}" \
    -e HYPERDROP_ACME_CA="${HYPERDROP_ACME_CA:-}" \
    "$IMAGE" >/dev/null || fail "docker run"

echo "HYPERDROP-STEP:6:health"
i=0
while [ $i -lt 30 ]; do
    i=$((i + 1))
    sleep 1
    if command -v curl >/dev/null 2>&1; then
        curl -fsS http://127.0.0.1/api/health >/dev/null 2>&1 && { echo "HYPERDROP-DONE"; exit 0; }
    else
        wget -qO- http://127.0.0.1/api/health >/dev/null 2>&1 && { echo "HYPERDROP-DONE"; exit 0; }
    fi
done
docker logs --tail 20 "$CONTAINER" >&2 || true
fail "health check timed out"
