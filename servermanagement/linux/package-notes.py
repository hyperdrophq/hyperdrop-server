#!/usr/bin/env python3
"""Writes the release notes a Server Management .deb and .rpm carry.

    package-notes.py MANIFEST VERSION OUTDIR

MANIFEST is website/downloads/server-management/releases.json, newest
first, and its newest entry must be VERSION. Into OUTDIR it writes, from
every entry's version, build, date and notes:

  changelog.yml   the package changelog in nfpm's chglog format, which nfpm
                  turns into the rpm's %changelog and the deb's
                  /usr/share/doc/hyperdrop-server-management/changelog.Debian.gz
  com.gethyperdrop.server-management.metainfo.xml
                  the AppStream component installed under /usr/share/metainfo,
                  where GNOME Software and KDE Discover read the description and
                  each release's notes

Both are JSON or XML written here, so no note is ever spliced into markup
unescaped.
"""
import json
import os
import sys
from xml.sax.saxutils import escape, quoteattr

APP_ID = "com.gethyperdrop.server-management"
PACKAGER = "HyperDrop"

METAINFO = """<?xml version="1.0" encoding="UTF-8"?>
<component type="desktop-application">
  <id>{app_id}</id>
  <metadata_license>CC0-1.0</metadata_license>
  <project_license>AGPL-3.0-only</project_license>
  <name>HyperDrop Server Management</name>
  <summary>Install and manage HyperDrop servers</summary>
  <description>
    <p>HyperDrop Server Management installs a HyperDrop share server on a Linux VPS over SSH or guides a Synology NAS through it, keeps a list of your servers, resets a lost second factor and removes HyperDrop.</p>
    <p>It opens its wizard in its own window and also has a command line and an MCP server for AI agents.</p>
  </description>
  <pkgname>hyperdrop-server-management</pkgname>
  <launchable type="desktop-id">hyperdrop-server-management.desktop</launchable>
  <icon type="stock">hyperdrop-server-management</icon>
  <url type="homepage">https://gethyperdrop.com/downloads/server-management/</url>
  <url type="vcs-browser">https://github.com/hyperdrophq/hyperdrop-server</url>
  <developer id="com.gethyperdrop">
    <name>HyperDrop</name>
  </developer>
  <categories>
    <category>Network</category>
  </categories>
  <provides>
    <binary>hyperdrop-server-management</binary>
  </provides>
  <content_rating type="oars-1.1"/>
  <releases>
{releases}
  </releases>
</component>
"""


def release_xml(entry):
    notes = [n.strip() for n in entry.get("notes", []) if n.strip()]
    if len(notes) == 1:
        body = f"        <p>{escape(notes[0])}</p>"
    else:
        items = "\n".join(f"          <li>{escape(n)}</li>" for n in notes)
        body = f"        <ul>\n{items}\n        </ul>"
    return (f"    <release version={quoteattr(entry['version'])} date={quoteattr(entry['date'])}>\n"
            f"      <description>\n{body}\n      </description>\n"
            f"    </release>")


def changelog_entry(entry):
    return {
        "semver": f"{entry['version']}-{entry['build']}",
        "date": f"{entry['date']}T00:00:00Z",
        "packager": PACKAGER,
        "deb": {"urgency": "low", "distributions": ["stable"]},
        "changes": [{"note": n.strip()} for n in entry.get("notes", []) if n.strip()],
    }


def main(argv):
    if len(argv) != 4:
        sys.exit("usage: package-notes.py MANIFEST VERSION OUTDIR")
    manifest, version, outdir = argv[1:]
    releases = json.load(open(manifest))["releases"]
    if not releases or releases[0]["version"] != version:
        sys.exit(f"the newest entry of {manifest} is not {version}")
    for entry in releases:
        if not any(n.strip() for n in entry.get("notes", [])):
            sys.exit(f"{entry['version']} ({entry['build']}) has no notes in {manifest}")
    with open(os.path.join(outdir, "changelog.yml"), "w") as f:
        json.dump([changelog_entry(e) for e in releases], f, indent=2)
        f.write("\n")
    with open(os.path.join(outdir, f"{APP_ID}.metainfo.xml"), "w") as f:
        f.write(METAINFO.format(app_id=APP_ID, releases="\n".join(release_xml(e) for e in releases)))


if __name__ == "__main__":
    main(sys.argv)
