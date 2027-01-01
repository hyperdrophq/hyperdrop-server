# HyperDrop Server

[![Checks](https://github.com/hyperdrophq/hyperdrop-server/actions/workflows/checks.yml/badge.svg)](https://github.com/hyperdrophq/hyperdrop-server/actions/workflows/checks.yml)

**Share files and folders by link, from a Linux server or Synology NAS you run.** Anyone can open
a link in a browser, with no account and no app.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/app-dark.webp">
  <img src="docs/images/app-light.webp" width="800" alt="The HyperDrop app for Mac: a list of shares, and one share with its link, password, expiry and an Add from NAS button">
</picture>

**[Demo](https://gethyperdrop.com/#sample-links)** ·
**[Install](#install)** ·
**[Docs](https://gethyperdrop.com/docs/)** ·
**[Website](https://gethyperdrop.com)**

HyperDrop is in beta. The server in this repository is open source; the apps are free but closed
source ([limits](#limits)).

## Install

You need a public IPv4 address, on the server or on your router, with port 443 reaching the server.
Use your own domain, or a free `<name>.hyperdrop.link` name, which also needs port 80. HTTPS
certificates are automatic.

**Linux** with systemd, x86_64 or ARM64:

```sh
curl -fsSL https://gethyperdrop.com/install.sh | sudo sh
```

Behind a home or office router, use `sudo HYPERDROP_BEHIND_NAT=1 sh` instead of `sudo sh`.
[Linux guide](https://gethyperdrop.com/docs/linux-server/) ·
[what the script changes](docs/configuration.md#the-linux-install)

**Synology** DSM 7 or 6.2: in Package Center, open Settings → Package Sources, add
`https://gethyperdrop.com/synology/`, then install HyperDrop from Community.
[Synology guide](https://gethyperdrop.com/docs/synology/)

**From your computer, over SSH**:
[Server Management](https://gethyperdrop.com/downloads/server-management/) is a guided installer for
macOS, Windows and Linux. The server needs its own public IPv4. Its source is here too:
[what it does on your server](docs/server-management.md).

**Docker**, x86_64 or ARM64: `ghcr.io/hyperdrophq/hyperdrop-server`. Start from
[`compose.yaml`](compose.yaml) and the [Docker guide](docs/docker.md). A container does not update
itself: you pull the new image.

Then get an [app](https://gethyperdrop.com/downloads/) for Mac, Windows, Linux, iPhone or Android, or
open `/app` on your server in a browser.

## What it does

- **Links with a password and an expiry.** A link opens the file itself, a file list, a photo and
  video gallery, or a web page.
- **NAS folders without copying.** Share a folder that is already on the server. The files stay where
  they are, and new ones can appear in the share by themselves.
- **Receive Inboxes.** Give people a link to upload files to you. What they send is never public.
- **Accounts and groups.** Each person gets an account with its own storage limit. Share with people
  or groups without a public link. Two-factor sign-in is required for administrators.
- **Audit log.** Sign-ins, changes, opened shares and downloads, exported as CSV or JSON Lines.
- **AI agents (MCP).** Connect Claude, ChatGPT or another MCP client to publish and update shares on
  your server.

Also: live shares relayed from your computer without storing them, text notes, static sites, link
previews, encrypted push notifications, and signed updates that a Linux server can install by itself.
[The full list, with what it does not do](https://gethyperdrop.com/docs/at-a-glance/).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/gallery-dark.webp">
  <img src="docs/images/gallery-light.webp" width="800" alt="What a recipient sees: a gallery of 300 photos and 6 videos, grouped by month, with a Download all button">
</picture>

*What a recipient sees: [the demo gallery](https://gethyperdrop.com/#sample-links).*

## How it compares

| | HyperDrop | [Nextcloud](https://github.com/nextcloud/server) | [PsiTransfer](https://github.com/psi-4ward/psitransfer) | Synology File Station links |
|---|---|---|---|---|
| Made for | Sharing by link | Files, sync and collaboration | Simple file transfer | Links to files on the NAS |
| Runs on | Linux or Synology, one program | [PHP, a database and a web server](https://docs.nextcloud.com/server/stable/admin_manual/installation/system_requirements.html) | Node.js or Docker | Synology only |
| Password and expiry on links | Yes | [Yes](https://docs.nextcloud.com/server/stable/user_manual/en/files/sharing.html) | Yes | [Yes](https://kb.synology.com/en-global/DSM/help/FileStation/sharing?version=7) |
| Upload link for outsiders | Yes | [Yes](https://docs.nextcloud.com/server/stable/user_manual/en/files/file_drop.html) | The upload page itself, open or behind one password | [Yes](https://kb.synology.com/en-global/DSM/help/FileStation/file_request?version=7) |
| Shares a folder already on the server | Yes | [Yes, set up by an admin](https://docs.nextcloud.com/server/stable/admin_manual/configuration_files/external_storage/local.html) | Not documented | Yes |
| Accounts | Yes | Yes | No | DSM accounts |
| Folder sync | **No** | Yes | No | With [Synology Drive](https://kb.synology.com/en-my/DSM/help/SynologyDriveClient/synologydriveclient) |
| Server licence | AGPL-3.0 | AGPL-3.0 | BSD-2-Clause | Part of DSM |

Pick Nextcloud for sync, or if the
[desktop client](https://github.com/nextcloud/desktop) must be open source too. Pick PsiTransfer for
a small drop page with no accounts. If File Station links already do what you need, you do not need
HyperDrop. Checked against each project's documentation in December 2026;
[tell us](https://github.com/hyperdrophq/hyperdrop-server/issues) if something is wrong.

## Limits

- **Beta.** It works today, and some parts are still being built.
- **The apps are closed source**, the web app and the `hyperdrop` command line included. They are free.
  This repository holds the server, the Synology package and Server Management.
- **No folder sync, no document editing and no S3 storage.**
- **No encryption at rest or end to end.** Encrypt the disk and every backup.
- **One server, one machine.** There is no cluster mode.
- **Single sign-on is a paid add-on in closed testing**, by invitation: Slack, Keycloak, authentik or
  another OpenID Connect provider, and SCIM with authentik. Google Workspace, Microsoft Entra ID, Okta
  and SAML 2.0 are not offered yet, although this source holds code for them.

## Security

- Report a vulnerability privately: [SECURITY.md](SECURITY.md).
- Uploaded files are served from a separate origin, `files.<domain>`, so an uploaded page cannot act as
  the app. [The security model](docs/security.md)
- Every release tagged here rebuilds byte for byte into the published Linux server binaries.
  [Check it yourself](docs/reproducible-builds.md)
- No analytics or telemetry. [Every network call the server makes on its own](docs/network-calls.md)

## Documentation

[Configuration](docs/configuration.md) ·
[HTTP API](docs/api.md) ·
[Design, layout and building](docs/building.md) ·
[Server Management](docs/server-management.md) ·
[Changelog](CHANGELOG.md) ·
[Contributing](CONTRIBUTING.md)

## License and author

Created by Dmitry Eroshenko.

The server, the Synology package and Server Management are licensed under the GNU Affero General
Public License, version 3 only (`AGPL-3.0-only`, [LICENSE](LICENSE)). If you run a modified server for
other people, the AGPL asks you to offer them its source. Third-party licences:
[server](server/THIRD-PARTY-NOTICES.txt), [Server Management](servermanagement/THIRD-PARTY-NOTICES.txt).
The HyperDrop name and logo are not covered by the code licence; see [TRADEMARKS.md](TRADEMARKS.md).
