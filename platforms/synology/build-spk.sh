#!/bin/bash
# Builds one .spk per architecture. An .spk is a plain tar: INFO,
# package.tgz (the payload), scripts/, conf/, wizard dirs, icons.
# Version comes from server/main.go, the contract's single source; the
# families and the INFO arch each one declares come from arches.tsv.
#
# HYPERDROP_LINUX_SERVER_DIR, when set, holds the linux server binaries
# platforms/release.sh built once (platforms/lib.sh, build_linux_servers); a
# family whose GOARCH is among them takes that binary instead of a build.
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck source=platforms/lib.sh
. ../lib.sh
VERSION=$(server_version ../..)
OUT="${1:-dist}"
mkdir -p "$OUT"

build_one() { # $1 = filename/feed family, $2 = GOARCH, $3 = GOARM or -, $4 = INFO arch list
    local syno="$1" goarch="$2" goarm="$3" info_arch="$4"
    [ "$goarm" != "-" ] || goarm=""
    local work
    work=$(mktemp -d)
    mkdir -p "$work/payload/bin"
    # The port-config .sc rides the payload: its resource entry resolves the
    # protocol-file inside the package target.
    mkdir -p "$work/payload/port_conf"
    cp port_conf/hyperdrop.sc "$work/payload/port_conf/"
    local prebuilt="${HYPERDROP_LINUX_SERVER_DIR:-}/hyperdrop-server-linux-$goarch"
    if [ -n "${HYPERDROP_LINUX_SERVER_DIR:-}" ] && [ -z "$goarm" ] && [ -s "$prebuilt" ]; then
        cp "$prebuilt" "$work/payload/bin/hyperdrop-server"
    else
        (cd ../../server && env CGO_ENABLED=0 GOOS=linux "GOARCH=$goarch" \
            ${goarm:+"GOARM=$goarm"} \
            go build -trimpath -ldflags='-s -w' \
            -o "$work/payload/bin/hyperdrop-server" .)
    fi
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

families=$(python3 arches.py families)
while IFS=$'\t' read -r syno goarch goarm info_arch; do
    build_one "$syno" "$goarch" "$goarm" "$info_arch"
done <<< "$families"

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
