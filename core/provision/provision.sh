#!/bin/sh
# HyperDrop server provisioner. Runs as root on the target VPS. Idempotent:
# safe to re-run for redeploys and upgrades (data lives in the
# hyperdrop-data volume and survives).
#
# Inputs (env):
#   HYPERDROP_ADMIN_PASSWORD  required — first-boot admin password (the server
#                             creates the admin account from it once; an
#                             existing admin always wins)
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
[ -n "${HYPERDROP_ADMIN_PASSWORD:-}" ] || fail "HYPERDROP_ADMIN_PASSWORD not set"
[ -f "$SRC_TARBALL" ] || fail "source tarball missing at $SRC_TARBALL"

echo "HYPERDROP-STEP:1:docker"
# Small VPSes (<1.5 GB RAM, no swap) get a 1 GB swapfile first: the server
# is compiled on-box by `docker build`, and the Go compiler on a 512 MB
# machine runs out of memory without it. Idempotent, persisted via fstab.
if [ ! -f /swapfile ]; then
    mem_kb=$(awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
    has_swap=$(awk 'NR>1 {print $1}' /proc/swaps 2>/dev/null)
    if [ "$mem_kb" -gt 0 ] && [ "$mem_kb" -lt 1500000 ] && [ -z "$has_swap" ]; then
        echo "small server: adding a 1 GB swapfile so the build cannot run out of memory…"
        if fallocate -l 1G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=1024 >/dev/null 2>&1; then
            chmod 600 /swapfile
            mkswap /swapfile >/dev/null 2>&1 || true
            swapon /swapfile 2>/dev/null || true
            if ! grep -q '^/swapfile' /etc/fstab 2>/dev/null; then
                echo '/swapfile none swap sw 0 0' >>/etc/fstab
            fi
        fi
    fi
fi
if ! command -v docker >/dev/null 2>&1; then
    # Fresh cloud VMs run their own package updates on first boot
    # (cloud-init, unattended-upgrades) and hold the dpkg lock — installing
    # Docker right away fails with "Could not get lock". Wait them out.
    if command -v cloud-init >/dev/null 2>&1; then
        # Cap the wait: a wedged cloud-init must not hang provisioning forever.
        if command -v timeout >/dev/null 2>&1; then
            timeout 600 cloud-init status --wait >/dev/null 2>&1 || true
        else
            cloud-init status --wait >/dev/null 2>&1 || true
        fi
    fi
    if command -v apt-get >/dev/null 2>&1; then
        n=0
        while ! apt-get -qq -o DPkg::Lock::Timeout=10 check >/dev/null 2>&1; do
            n=$((n + 1))
            if [ "$n" -eq 1 ]; then echo "waiting for the system's first-boot package updates to finish…"; fi
            if [ "$n" -gt 40 ]; then fail "another package manager held the apt lock for over 10 minutes"; fi
            sleep 5
        done
    fi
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
# Tarballs built by macOS bsdtar carry Apple xattr pax headers; GNU tar
# warns once per file ("Ignoring unknown extended header keyword…") and
# floods the log. Suppress when the flag exists (GNU tar); harmless keys
# are skipped either way.
TAR_QUIET=""
if tar --warning=no-unknown-keys --version >/dev/null 2>&1; then
    TAR_QUIET="--warning=no-unknown-keys"
fi
tar $TAR_QUIET -xzf "$SRC_TARBALL" -C "$SRC_DIR" || fail "extract source"

echo "HYPERDROP-STEP:3:build"
# DOCKER_BUILDKIT=1: the Dockerfile uses BuildKit cache mounts (incremental
# Go compiles across updates). Default since Docker 23; the env makes older
# pre-existing daemons (≥18.09) use it too.
DOCKER_BUILDKIT=1 docker build -t "$IMAGE" "$SRC_DIR" || fail "docker build"

echo "HYPERDROP-STEP:4:volume"
docker volume create "$VOLUME" >/dev/null || fail "docker volume"

# Downgrade guard: before we tear down the running container, verify THIS
# freshly-built image can load the existing data volume. A data schema newer
# than this binary (exit 3) means the client app is out of date — abort with a
# distinct label and leave the working server untouched. Exit 0 = ok to deploy;
# any other non-zero = the check itself failed (broken image / unreadable data).
rc=0
docker run --rm -v "$VOLUME":/data "$IMAGE" checkschema || rc=$?
[ "$rc" = 3 ] && fail "app-outdated"
[ "$rc" = 0 ] || fail "schema-check"

echo "HYPERDROP-STEP:5:run"
docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
# Log rotation (--log-opt): unbounded json-file logs are the classic
# years-later disk killer on a set-and-forget server.
docker run -d --name "$CONTAINER" --restart unless-stopped \
    --log-opt max-size=20m --log-opt max-file=3 \
    -p 80:80 -p 443:443 \
    -v "$VOLUME":/data \
    -e HYPERDROP_ADMIN_PASSWORD="$HYPERDROP_ADMIN_PASSWORD" \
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
