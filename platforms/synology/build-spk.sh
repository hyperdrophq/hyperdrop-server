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

build_one() { # $1 = GOARCH, $2 = filename/feed family, $3 = GOARM, $4 = INFO arch list
    local goarch="$1" syno="$2" goarm="$3" info_arch="$4"
    local work
    work=$(mktemp -d)
    mkdir -p "$work/payload/bin"
    # The port-config .sc rides the payload: its resource entry resolves the
    # protocol-file inside the package target.
    mkdir -p "$work/payload/port_conf"
    cp port_conf/hyperdrop.sc "$work/payload/port_conf/"
    (cd ../../server && env CGO_ENABLED=0 GOOS=linux "GOARCH=$goarch" \
        ${goarm:+"GOARM=$goarm"} \
        go build -trimpath -ldflags='-s -w' \
        -o "$work/payload/bin/hyperdrop-server" .)
    tar -czf "$work/package.tgz" -C "$work/payload" .
    local sum
    sum=$(md5one "$work/package.tgz")
    cp -R scripts conf WIZARD_UIFILES UNINST_UIFILES \
        PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG "$work/"
    sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$info_arch/" \
        -e "s/@CHECKSUM@/$sum/" -e "s/@OSMIN@/7.0-40000/" \
        INFO.in > "$work/INFO"
    # The package's own changelog: this version's notes from the server
    # manifest as one line of plain text, quoted the way INFO wants.
    python3 - "$VERSION" "$work/INFO" <<'PY'
import json, sys
version, info = sys.argv[1:3]
releases = json.load(open("../../website/downloads/server/releases.json"))["releases"]
notes = next((r.get("notes", []) for r in releases if r["version"] == version), [])
text = " ".join(n.strip() for n in notes).replace("\\", "\\\\").replace('"', '\\"')
body = open(info).read().replace("@CHANGELOG@", text)
open(info, "w").write(body)
PY
    local spk="$OUT/hyperdrop-$VERSION-dsm7-$syno.spk"
    (cd "$work" && tar -cf - INFO package.tgz scripts conf WIZARD_UIFILES \
        UNINST_UIFILES PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG) > "$spk"
    echo "built $spk"
    rm -rf "$work"
}

build_one amd64 x86_64 "" "x86_64"
# Synology calls the 64-bit ARM package family armv8; aarch64 is the Linux
# machine/Go architecture and remains the human-facing filename label.
build_one arm64 aarch64 "" "armv8"
# Several older 32-bit ARM platforms have their own Package Arch rather than
# belonging to Synology's small armv7 family, but run the same GOARM=7 binary.
build_one arm armv7 7 "armv7 alpine alpine4k armada370 armada375 armada38x armadaxp comcerto2k cypress dakota hawkeye hi3535 ipq806x monaco northstarplus"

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
