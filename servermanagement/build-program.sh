#!/bin/sh
# Builds the Server Management programs of the Windows and Linux downloads
# exactly as a HyperDrop release does: the release builds with this script,
# and so can anyone with the source, which is what makes a published program
# checkable against it (docs/reproducible-builds.md in the public
# repository).
#
#   build-program.sh OUTDIR [TARGET...]
#
# TARGET names the program of one download (default: all seven):
#   windows-amd64                     the Windows zip's .exe
#   linux-amd64, linux-arm64          the Linux zips' program
#   linux-amd64-deb, linux-arm64-deb  the program inside the .deb
#   linux-amd64-rpm, linux-arm64-rpm  the program inside the .rpm
# A packaged program differs from the zip's by one linked string, the package
# format, which stops a copy the package manager owns from replacing itself.
#
# Writes OUTDIR/hyperdrop-server-management-<target> (.exe for Windows).
# Everything that changes the program's bytes is fixed here rather than taken
# from the machine: the Go toolchain is exactly the version go.mod's go line
# names (GOTOOLCHAIN fetches it when the installed go differs, which needs
# go 1.21 or newer), every build variable is set (a go.work outside the
# checkout is ignored, GOWORK=off), cgo is off, the source path is trimmed,
# and no version-control stamp is linked, so the same source builds the same
# bytes in any checkout, on any machine. The Mac app is not built here: it
# links the system's web view through cgo and carries Apple's signature, so
# its bytes are not the source's alone.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:?usage: build-program.sh OUTDIR [TARGET...]}
shift
[ $# -gt 0 ] || set -- windows-amd64 linux-amd64 linux-arm64 linux-amd64-deb linux-arm64-deb linux-amd64-rpm linux-arm64-rpm

for target in "$@"; do
  case "$target" in
    windows-amd64 | linux-amd64 | linux-arm64) ;;
    linux-amd64-deb | linux-arm64-deb | linux-amd64-rpm | linux-arm64-rpm) ;;
    *)
      echo "build-program.sh: unknown target $target (windows-amd64, linux-amd64, linux-arm64, linux-amd64-deb, linux-arm64-deb, linux-amd64-rpm, linux-arm64-rpm)" >&2
      exit 2
      ;;
  esac
done

go_line=$(sed -n 's/^go \([0-9][0-9.]*\)$/\1/p' "$here/go.mod")
[ -n "$go_line" ] || { echo "build-program.sh: no go line in $here/go.mod" >&2; exit 1; }
toolchain="go$go_line"

GOTOOLCHAIN=$toolchain
GOWORK=off
CGO_ENABLED=0
GOFLAGS=
GOEXPERIMENT=
GOFIPS140=off
GOAMD64=v1
GOARM64=v8.0
export GOTOOLCHAIN GOWORK CGO_ENABLED GOFLAGS GOEXPERIMENT GOFIPS140 GOAMD64 GOARM64

have=$(cd "$here" && go env GOVERSION) || {
  echo "build-program.sh: go env GOVERSION failed; the build needs go 1.21 or newer to fetch $toolchain" >&2
  exit 1
}
[ "$have" = "$toolchain" ] || {
  echo "build-program.sh: the build runs on $have, not $toolchain (servermanagement/go.mod); the bytes would differ" >&2
  exit 1
}

mkdir -p "$out"
out=$(cd "$out" && pwd)

for target in "$@"; do
  goos=${target%%-*}
  rest=${target#*-}
  goarch=${rest%%-*}
  ldflags='-s -w'
  case "$target" in
    *-deb) ldflags="$ldflags -X hyperdrop/servermanagement.Package=deb" ;;
    *-rpm) ldflags="$ldflags -X hyperdrop/servermanagement.Package=rpm" ;;
  esac
  bin="$out/hyperdrop-server-management-$target"
  [ "$goos" = windows ] && bin="$bin.exe"
  echo "==> building hyperdrop-server-management $target with $toolchain"
  (cd "$here" && GOOS="$goos" GOARCH="$goarch" go build -trimpath -buildvcs=false \
    -ldflags="$ldflags" -o "$bin" ./cmd/hyperdrop-server-management)
done
