#!/bin/sh
# Writes website/install.sh from platforms/linux/install.sh.in, the newest
# entry of the server manifest and the provisioner in
# core/provision/provision.sh. Pure sh plus python3 so the pipeline
# regenerates it on Linux and diffs the committed file, the way it diffs the
# feeds and the appcast. Deterministic: the same inputs write the same bytes.
#
#   build-installer.sh [--manifest FILE] [--out FILE]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
manifest="$root/website/downloads/server/releases.json"
out="$root/website/install.sh"
while [ $# -gt 0 ]; do
  case "$1" in
    --manifest) manifest="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    *) echo "usage: build-installer.sh [--manifest FILE] [--out FILE]" >&2; exit 2 ;;
  esac
done
python3 - "$here/install.sh.in" "$root/core/provision/provision.sh" "$manifest" "$out" <<'PY'
import json, re, sys
template, provisioner, manifest, out = sys.argv[1:5]
entry = json.load(open(manifest))["releases"][0]
linux = entry.get("linux") or {}
for arch in ("amd64", "arm64"):
    sha = (linux.get(arch) or {}).get("sha256") or ""
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        sys.exit(f"{manifest}: {entry.get('version')} has no linux.{arch}.sha256; run platforms/linux/release.sh")
script = open(provisioner).read()
if "HYPERDROP_PROVISION_SH" in script:
    sys.exit("the provisioner contains the heredoc delimiter HYPERDROP_PROVISION_SH")
if not script.endswith("\n"):
    script += "\n"
text = open(template).read()
for key, value in (("@VERSION@", entry["version"]),
                   ("@SHA_AMD64@", linux["amd64"]["sha256"]),
                   ("@SHA_ARM64@", linux["arm64"]["sha256"])):
    if text.count(key) != 1:
        sys.exit(f"{template} must hold {key} exactly once")
    text = text.replace(key, value)
if text.count("@PROVISIONER@\n") != 1:
    sys.exit(f"{template} must hold @PROVISIONER@ on a line of its own, once")
text = text.replace("@PROVISIONER@\n", script)
with open(out, "w") as f:
    f.write(text)
print(f"wrote {out} for {entry['version']}")
PY
sh -n "$out"
