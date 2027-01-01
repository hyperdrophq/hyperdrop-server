#!/bin/sh
# Prepares the build context of docker/Dockerfile: builds this checkout's
# server for amd64 and arm64 with platforms/linux/build-server.sh, and with
# --release refuses unless both are the bytes the published release signed.
#
#   docker/context.sh [--release BASEURL] OUTDIR
#
# OUTDIR must not exist. BASEURL is where the release's signatures are
# (https://gethyperdrop.com/downloads/server).
set -eu
usage="usage: docker/context.sh [--release BASEURL] OUTDIR"
base=""
if [ "${1:-}" = --release ]; then
  base=${2:?$usage}
  base=${base%/}
  shift 2
fi
out=${1:?$usage}
[ ! -e "$out" ] || { echo "context.sh: $out exists" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^const version = "\(.*\)"$/\1/p' "$root/server/main.go")
[ -n "$version" ] || { echo "context.sh: no version in server/main.go" >&2; exit 1; }

if command -v sha256sum >/dev/null 2>&1; then
  sum() { sha256sum "$1" | cut -d' ' -f1; }
else
  sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"$root/platforms/linux/build-server.sh" "$work" amd64 arm64
mkdir -p "$out/data"
for arch in amd64 arm64; do
  bin="$work/hyperdrop-server-linux-$arch"
  if [ -n "$base" ]; then
    curl -fsSL "$base/hyperdrop-server-$version-linux-$arch.gz.sig" -o "$work/$arch.sig"
    built=$(sum "$bin")
    signed=$(sed -n 's/^sha256 \([0-9a-f]\{64\}\)$/\1/p' "$work/$arch.sig")
    if [ -z "$built" ] || [ "$built" != "$signed" ]; then
      echo "context.sh: linux/$arch built here is $built; release $version signed ${signed:-nothing}" >&2
      exit 1
    fi
    echo "linux/$arch is the signed release $version: $built"
  fi
  mkdir "$out/$arch"
  cp "$bin" "$out/$arch/hyperdrop-server"
done
cp "$root/LICENSE" "$root/server/THIRD-PARTY-NOTICES.txt" "$out/"
