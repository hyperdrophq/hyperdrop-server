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

# DSM enforces "same major number of current os in os_min_ver" (install
# error 261, seen live on DSM 7.3), so one spk cannot target both
# generations: each arch ships a dsm6 and a dsm7 variant. Only the INFO
# differs; the scripts branch on the DSM version at run time either way.
osmin_for() { # $1 = dsm6|dsm7
    case "$1" in
    dsm6) echo "6.0-7321" ;;
    dsm7) echo "7.0-40000" ;;
    esac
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
    local dsm
    for dsm in dsm7 dsm6; do
        sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$info_arch/" \
            -e "s/@CHECKSUM@/$sum/" -e "s/@OSMIN@/$(osmin_for $dsm)/" \
            INFO.in > "$work/INFO"
        local spk="$OUT/hyperdrop-$VERSION-$dsm-$syno.spk"
        (cd "$work" && tar -cf - INFO package.tgz scripts conf WIZARD_UIFILES \
            UNINST_UIFILES PACKAGE_ICON.PNG PACKAGE_ICON_256.PNG) > "$spk"
        echo "built $spk"
    done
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
