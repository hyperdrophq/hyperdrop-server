#!/bin/bash
# Builds one .spk per architecture. An .spk is a plain tar: INFO,
# package.tgz (the payload), scripts/, conf/, wizard dirs, icons.
# Version comes from server/main.go, the contract's single source.
set -euo pipefail
cd "$(dirname "$0")"
VERSION=$(sed -n 's/^const version = "\(.*\)"$/\1/p' ../../server/main.go)
[ -n "$VERSION" ] || { echo "could not read version from server/main.go" >&2; exit 1; }
OUT="${1:-dist}"
mkdir -p "$OUT"

md5one() {
    md5 -q "$1" 2>/dev/null || md5sum "$1" | cut -d' ' -f1
}

build_one() { # $1 = GOARCH, $2 = synology arch name, $3 = GOARM ("" for none)
    local goarch="$1" syno="$2" goarm="$3"
    local work
    work=$(mktemp -d)
    mkdir -p "$work/payload/bin"
    (cd ../../server && env CGO_ENABLED=0 GOOS=linux "GOARCH=$goarch" \
        ${goarm:+"GOARM=$goarm"} \
        go build -trimpath -ldflags='-s -w' \
        -o "$work/payload/bin/hyperdrop-server" .)
    tar -czf "$work/package.tgz" -C "$work/payload" .
    local sum
    sum=$(md5one "$work/package.tgz")
    sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$syno/" -e "s/@CHECKSUM@/$sum/" \
        INFO.in > "$work/INFO"
    cp -R scripts conf WIZARD_UIFILES UNINST_UIFILES \
        PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG "$work/"
    local spk="$OUT/hyperdrop-$VERSION-$syno.spk"
    (cd "$work" && tar -cf - INFO package.tgz scripts conf WIZARD_UIFILES \
        UNINST_UIFILES PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG) > "$spk"
    rm -rf "$work"
    echo "built $spk"
}

build_one amd64 x86_64 ""
build_one arm64 aarch64 ""
build_one arm armv7 7

# Verify: members present, binaries static, checksum honest.
for spk in "$OUT"/hyperdrop-"$VERSION"-*.spk; do
    tar -tf "$spk" | grep -q '^INFO$' || { echo "$spk: no INFO" >&2; exit 1; }
    tar -tf "$spk" | grep -q '^package.tgz$' || { echo "$spk: no payload" >&2; exit 1; }
    v=$(mktemp -d)
    tar -xf "$spk" -C "$v" INFO package.tgz
    tar -xzf "$v/package.tgz" -C "$v" ./bin/hyperdrop-server
    file "$v/bin/hyperdrop-server" | grep -q 'statically linked' \
        || { echo "$spk: binary not static" >&2; exit 1; }
    want=$(sed -n 's/^checksum="\(.*\)"$/\1/p' "$v/INFO")
    got=$(md5one "$v/package.tgz")
    [ "$want" = "$got" ] || { echo "$spk: checksum mismatch" >&2; exit 1; }
    rm -rf "$v"
done
echo "all packages verified"
