#!/bin/zsh
# Builds HyperDrop Server Management for this Mac from the source beside it:
# the program (cgo, which links the system's web view, for this Mac's
# architecture) inside the bundle bundle.sh assembles, signed ad hoc.
#
#   servermanagement/build-mac.sh        # from anywhere
#
# Writes .build/HyperDrop Server Management.app beside this script and
# installs nothing. A copy built here is not the released app byte for byte:
# the release is built for both architectures and carries Apple's Developer
# ID signature and notarization ticket, which only the publisher can make.
# The Windows and Linux programs do rebuild byte for byte (build-program.sh).
[ -n "${ZSH_VERSION:-}" ] || exec /bin/zsh "$0" "$@"
set -euo pipefail
cd "$(dirname "$0")"
SS_DIR="$PWD"
PRODUCT="HyperDrop Server Management"
OUT="$SS_DIR/.build"
APP="$OUT/$PRODUCT.app"

source "$SS_DIR/bundle.sh"

mkdir -p "$OUT"
echo "==> go build hyperdrop-server-management (cgo, $(uname -m))"
( cd "$SS_DIR" && CGO_ENABLED=1 go build -trimpath -o "$OUT/hyperdrop-server-management" ./cmd/hyperdrop-server-management )
read -r VERSION BUILD <<<"$("$OUT/hyperdrop-server-management" --version)"

assemble_management_bundle "$APP" "$OUT/hyperdrop-server-management" "$VERSION" "$BUILD"
echo "==> codesign ($PRODUCT $VERSION build $BUILD, ad hoc)"
sign_management_bundle "$APP" - --timestamp=none
echo "built $APP ($VERSION, build $BUILD)"
