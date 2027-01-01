#!/bin/zsh
# Sourced (zsh) by every script that builds the Mac app: the bundle each
# assembles and signs.
#
#   Contents/MacOS/hyperdrop-server-management
#   Contents/Resources/AppIcon.icns
#   Contents/Resources/LICENSE.txt                      the licence of HyperDrop's own code
#   Contents/Resources/THIRD-PARTY-NOTICES.txt          the notices of the code linked into it
#   Contents/Info.plist                                 macos/Info.plist, versions filled in
SS_DIR="${${(%):-%x}:A:h}"

# management_license prints the path of the licence HyperDrop's own code is
# under: the repository's LICENSE, which the public repository keeps at its
# root and the monorepo with the public tree's own files.
management_license() {
  local f
  for f in "$SS_DIR/../LICENSE" "$SS_DIR/../platforms/opensource/tree/LICENSE"; do
    [[ -f "$f" ]] && { print -r -- "${f:A}"; return 0; }
  done
  echo "no LICENSE beside servermanagement/ (../LICENSE or ../platforms/opensource/tree/LICENSE)" >&2
  return 1
}

# assemble_management_bundle APP WIZARD VERSION BUILD: writes APP from the wizard
# binary WIZARD, replacing any previous APP.
assemble_management_bundle() {
  local app="$1" wizard="$2" version="$3" build="$4"
  rm -rf "$app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
  cp "$wizard" "$app/Contents/MacOS/hyperdrop-server-management"
  cp "$SS_DIR/macos/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
  cp "$(management_license)" "$app/Contents/Resources/LICENSE.txt"
  cp "$SS_DIR/THIRD-PARTY-NOTICES.txt" "$app/Contents/Resources/THIRD-PARTY-NOTICES.txt"
  sed -e "s/@VERSION@/$version/g" -e "s/@BUILD@/$build/g" "$SS_DIR/macos/Info.plist" > "$app/Contents/Info.plist"
  plutil -lint "$app/Contents/Info.plist" >/dev/null
}

# sign_management_bundle APP IDENTITY TIMESTAMP: signs the bundle with the
# hardened runtime. TIMESTAMP is --timestamp (a release, which notarization
# requires) or --timestamp=none (a dev build, which needs no network).
sign_management_bundle() {
  local app="$1" identity="$2" timestamp="$3"
  codesign --force --sign "$identity" --identifier com.gethyperdrop.server-management --options runtime \
    "$timestamp" "$app"
  codesign --verify --strict "$app" || { echo "signature verification failed" >&2; return 1; }
}
