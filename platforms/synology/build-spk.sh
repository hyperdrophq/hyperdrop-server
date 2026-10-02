#!/bin/bash
# Builds one .spk per DSM generation and architecture. An .spk is a plain
# tar: INFO, package.tgz (the payload), scripts/, conf/, wizard dirs, icons.
# Version comes from server/main.go, the contract's single source; the
# generations, the families and the INFO arch each one declares come from
# arches.tsv.
#
# One script tree serves both generations: build_one stamps the generation
# into scripts/common (@DSM@) and the shared-folder grant path into the
# install wizard (@FOLDER_GRANT@), and a generation with its own privilege
# file (dsm<major>/privilege) ships that one instead of conf/privilege.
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

# folder_grant MAJOR: where the DSM admin grants the package read access to a
# shared folder. DSM 6 lists no package users there, so the DSM 6 package's
# postinst puts its user in a group of its own (scripts/common, FOLDER_GROUP).
folder_grant() {
    case "$1" in
    6) echo "Control Panel, Shared Folder, Edit, Permissions, Local groups, hyperdrop-folders" ;;
    *) echo "Control Panel, Shared Folder, Edit, Permissions, System internal user, HyperDrop" ;;
    esac
}

build_one() { # $1 = DSM major, $2 = filename/feed family, $3 = GOARCH, $4 = GOARM or -, $5 = INFO arch list, $6 = os_min_ver
    local major="$1" syno="$2" goarch="$3" goarm="$4" info_arch="$5" osmin="$6"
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
    # --no-xattrs: macOS tar otherwise records each file's extended
    # attributes as pax headers that a NAS's tar does not know.
    tar --no-xattrs -czf "$work/package.tgz" -C "$work/payload" .
    local sum
    sum=$(md5one "$work/package.tgz")
    cp -R scripts conf WIZARD_UIFILES \
        PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG "$work/"
    if [ -f "dsm$major/privilege" ]; then
        cp "dsm$major/privilege" "$work/conf/privilege"
    fi
    sed -e "s/@DSM@/$major/" scripts/common > "$work/scripts/common"
    sed -e "s/@FOLDER_GRANT@/$(folder_grant "$major")/" \
        WIZARD_UIFILES/install_uifile > "$work/WIZARD_UIFILES/install_uifile"
    sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$info_arch/" \
        -e "s/@CHECKSUM@/$sum/" -e "s/@OSMIN@/$osmin/" \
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
    local spk="$OUT/hyperdrop-$VERSION-dsm$major-$syno.spk"
    (cd "$work" && tar --no-xattrs -cf - INFO package.tgz scripts conf WIZARD_UIFILES \
        PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG) > "$spk"
    echo "built $spk"
    rm -rf "$work"
}

builds=$(python3 arches.py families)
while IFS=$'\t' read -r major syno goarch goarm info_arch osmin; do
    build_one "$major" "$syno" "$goarch" "$goarm" "$info_arch" "$osmin"
done <<< "$builds"

# Verify: members present, binaries static, checksum honest, every
# placeholder stamped, and each package's generation the one its name says.
for spk in "$OUT"/hyperdrop-"$VERSION"-*.spk; do
    tar -tf "$spk" | grep -q '^INFO$' || { echo "$spk: no INFO" >&2; exit 1; }
    tar -tf "$spk" | grep -q '^package.tgz$' || { echo "$spk: no payload" >&2; exit 1; }
    # DSM reads the uninstall wizard (the delete-data choice) from this exact
    # path; anywhere else it uninstalls without asking.
    tar -tf "$spk" | grep -q '^WIZARD_UIFILES/uninstall_uifile$' \
        || { echo "$spk: no WIZARD_UIFILES/uninstall_uifile" >&2; exit 1; }
    v=$(mktemp -d)
    tar -xf "$spk" -C "$v"
    tar -xzf "$v/package.tgz" -C "$v" ./bin/hyperdrop-server
    file "$v/bin/hyperdrop-server" | grep -q 'statically linked' \
        || { echo "$spk: binary not static" >&2; exit 1; }
    want=$(sed -n 's/^checksum="\(.*\)"$/\1/p' "$v/INFO")
    got=$(md5one "$v/package.tgz")
    [ "$want" = "$got" ] || { echo "$spk: checksum mismatch" >&2; exit 1; }
    if grep -rq '@[A-Z_]*@' "$v/INFO" "$v/scripts" "$v/WIZARD_UIFILES"; then
        echo "$spk: an unstamped placeholder is left" >&2; exit 1
    fi
    major=$(basename "$spk" | sed -n 's/.*-dsm\([0-9]*\)-.*/\1/p')
    grep -q "^DSM_MAJOR=\"$major\"$" "$v/scripts/common" \
        || { echo "$spk: scripts/common is not stamped for DSM $major" >&2; exit 1; }
    grep -q "^os_min_ver=\"$major\." "$v/INFO" \
        || { echo "$spk: os_min_ver is not DSM $major" >&2; exit 1; }
    rm -rf "$v"
done
echo "all packages verified"
