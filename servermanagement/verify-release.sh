#!/bin/sh
# Checks that a published HyperDrop Server Management release is built from
# this source: builds the checkout's Windows and Linux programs with
# build-program.sh, downloads each release download with the signature of
# the program inside it, takes that program out and compares it, byte for
# byte, with the one built here.
#
#   verify-release.sh [--base URL] VERSION-BUILD [TARGET...]
#
# Check out the release first (git checkout server-management-vVERSION-BUILD):
# the checkout must be that version and build. TARGET is one of
# build-program.sh's (default: all seven). --base is where the release is
# published (default https://gethyperdrop.com/downloads/server-management).
#
# What is compared is the program, not the download around it: a zip, a .deb
# and an .rpm carry timestamps, and an .rpm a package signature, so their own
# bytes differ from build to build. The program inside does not. The
# signature is the release's own statement of that program's SHA-256, checked
# under the Server Management release keys in core/serversig. The Mac app is
# not checked: it is built with cgo and carries Apple's signature, so only
# its publisher can make its bytes.
#
# It ends with one line per target: "same bytes", "DIFFERENT" or
# "SIGNATURE INVALID", then "not checked" for each target it was not asked
# for and for the Mac app. Exit 0 when every target asked for is the same
# bytes under a valid signature, 1 when one is not or the release publishes
# no program signatures, 2 on a usage error, 3 when a file could not be
# fetched (which says nothing about the release).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
usage="usage: verify-release.sh [--base URL] VERSION-BUILD [TARGET...]"
base="https://gethyperdrop.com/downloads/server-management"
release=""
targets=""
while [ $# -gt 0 ]; do
  case "$1" in
    --base) base="${2:?$usage}"; shift 2 ;;
    -h | --help) echo "$usage"; exit 0 ;;
    -*) echo "$usage" >&2; exit 2 ;;
    *)
      if [ -z "$release" ]; then release=$1; else targets="$targets $1"; fi
      shift
      ;;
  esac
done
[ -n "$release" ] || { echo "$usage" >&2; exit 2; }
base=${base%/}
all="windows-amd64 linux-amd64 linux-arm64 linux-amd64-deb linux-arm64-deb linux-amd64-rpm linux-arm64-rpm"
[ -n "$targets" ] || targets=$all

version=${release%-*}
build=${release##*-}
case "$release" in
  *-*) ;;
  *) echo "verify-release.sh: $release is not VERSION-BUILD (1.8.0-30)" >&2; exit 2 ;;
esac
have_version=$(sed -n 's/^[[:space:]]*Version[[:space:]]*=[[:space:]]*"\(.*\)"$/\1/p' "$here/version.go")
have_build=$(sed -n 's/^[[:space:]]*Build[[:space:]]*=[[:space:]]*\([0-9][0-9]*\)$/\1/p' "$here/version.go")
if [ "$have_version" != "$version" ] || [ "$have_build" != "$build" ]; then
  echo "verify-release.sh: this checkout is Server Management $have_version-$have_build, not $release; check out the release first: git checkout server-management-v$release" >&2
  exit 2
fi
command -v curl >/dev/null 2>&1 || { echo "verify-release.sh: needs curl" >&2; exit 2; }
if command -v sha256sum >/dev/null 2>&1; then
  sum() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sum() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  echo "verify-release.sh: needs sha256sum or shasum" >&2
  exit 2
fi

# download TARGET: the release's file name for TARGET's download.
download() {
  case "$1" in
    linux-amd64-deb) echo "hyperdrop-server-management_$version-${build}_amd64.deb" ;;
    linux-arm64-deb) echo "hyperdrop-server-management_$version-${build}_arm64.deb" ;;
    linux-amd64-rpm) echo "hyperdrop-server-management-$version-$build.x86_64.rpm" ;;
    linux-arm64-rpm) echo "hyperdrop-server-management-$version-$build.aarch64.rpm" ;;
    windows-amd64 | linux-amd64 | linux-arm64) echo "server-management-$version-$build-$1.zip" ;;
    *) return 1 ;;
  esac
}
for target in $targets; do
  download "$target" >/dev/null || {
    echo "verify-release.sh: unknown target $target (windows-amd64, linux-amd64, linux-arm64, linux-amd64-deb, linux-arm64-deb, linux-amd64-rpm, linux-arm64-rpm)" >&2
    exit 2
  }
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# not_checked: one line for each target this run was not asked for, and one
# for the Mac app.
not_checked() {
  for target in $all; do
    case " $targets " in
      *" $target "*) ;;
      *) echo "$target: not checked (not asked for)" ;;
    esac
  done
  echo "macos: not checked (the Mac app links C code for its window and carries Apple's signature and notarization, so it cannot be compared byte for byte)"
}

# fetch URL FILE: 0 when FILE holds what URL serves; 4 when the site answers
# that there is no such file (404, or a file:// path that does not exist);
# 1 for any other failure, with the reason in $why.
fetch() {
  why=""
  code=$(curl -sSL -o "$2" -w '%{http_code}' "$1" 2>"$work/curl.err") || {
    status=$?
    [ "$status" = 37 ] && return 4
    why=$(tr '\n' ' ' <"$work/curl.err")
    return 1
  }
  case "$code" in
    200 | 000) return 0 ;;
    404) return 4 ;;
  esac
  why="HTTP $code"
  return 1
}

not_checked

# The signatures first: a release that publishes none was made before its
# programs could be rebuilt, and building would prove nothing about it.
for target in $targets; do
  name="server-management-$version-$build-$target.program.sig"
  got=0
  fetch "$base/$name" "$work/$target.program.sig" || got=$?
  case "$got" in
    0) ;;
    4)
      echo "verify-release.sh: no program signature published for $release ($base/$name): this release cannot be checked" >&2
      exit 1
      ;;
    *)
      echo "verify-release.sh: could not fetch $base/$name ($why): nothing was checked" >&2
      exit 3
      ;;
  esac
done

# The ML-DSA signatures of the same statements, which verify-program checks
# when they are beside the others. An older release publishes none.
for target in $targets; do
  name="server-management-$version-$build-$target.program.mldsa.sig"
  got=0
  fetch "$base/$name" "$work/$target.program.mldsa.sig" || got=$?
  case "$got" in
    0) ;;
    4) rm -f "$work/$target.program.mldsa.sig" ;;
    *)
      echo "verify-release.sh: could not fetch $base/$name ($why): nothing was checked" >&2
      exit 3
      ;;
  esac
done

# shellcheck disable=SC2086 # the targets are words
"$here/build-program.sh" "$work/built" $targets
(cd "$here" && GOWORK=off CGO_ENABLED=0 go build -o "$work/verify-program" ./cmd/verify-program)

failed=0
summary=""
for target in $targets; do
  name=$(download "$target")
  program="$work/built/hyperdrop-server-management-$target"
  case "$target" in windows-*) program="$program.exe" ;; esac
  got=0
  fetch "$base/$name" "$work/$name" || got=$?
  case "$got" in
    0) ;;
    4) echo "verify-release.sh: the release publishes a program signature for $target and no $name ($base/$name)" >&2; exit 1 ;;
    *) echo "verify-release.sh: could not fetch $base/$name ($why): nothing was checked" >&2; exit 3 ;;
  esac
  valid=yes
  "$work/verify-program" -archive -out "$work/published-$target" "$work/$name" "$work/$target.program.sig" >/dev/null 2>"$work/verify.err" || valid=no
  echo ""
  echo "$target ($name)"
  echo "  built from this source     $(sum "$program")"
  if [ ! -f "$work/published-$target" ]; then
    echo "  inside the published file  not read: $(cat "$work/verify.err")"
    summary="$summary
$target: DIFFERENT"
    failed=1
    continue
  fi
  echo "  inside the published file  $(sum "$work/published-$target")"
  if ! cmp -s "$program" "$work/published-$target"; then
    summary="$summary
$target: DIFFERENT"
    failed=1
  elif [ "$valid" = no ]; then
    echo "  the release's program signature does not verify over it"
    summary="$summary
$target: SIGNATURE INVALID"
    failed=1
  else
    if [ -f "$work/$target.program.mldsa.sig" ]; then
      echo "  the release's program signatures (Ed25519 and ML-DSA) verify over it"
    else
      echo "  the release's program signature verifies over it"
    fi
    summary="$summary
$target: same bytes"
  fi
done
echo "$summary"
not_checked
exit "$failed"
