# Design, layout and building

How the server is put together, where things are in this repository, and how to build and run it
yourself. To install a server, start with the [README](../README.md#install); the settings are in
[`docs/configuration.md`](configuration.md).

## Design in one paragraph

One Go binary, the standard library's HTTP server plus
[CertMagic](https://github.com/caddyserver/certmagic) for certificates, one SQLite database for
every row (`server/internal/metadb`) with the audit log in a second one
(`server/internal/auditlog`), and uploaded bytes as plain files under `shares/<id>/files/`
(`server/internal/sharefs`). Uploaded bytes are served from a separate origin, `files.<domain>`, so
an uploaded HTML page can never run on the origin that holds a viewer's cookies
(`server/internal/api/origins.go`). The HTTP API is described in [`docs/api.md`](api.md), the
settings and the install layout in [`docs/configuration.md`](configuration.md), and the
security model in [`docs/security.md`](security.md).

## Layout

| Path | What it is |
|---|---|
| `server/` | The server (`package main`) and its internal packages |
| `core/` | The small, pure decision packages the server shares with every HyperDrop client (no I/O), and the packages Server Management is built from: the SSH provisioner, the base of the API client, the DNS checks, the join code, the release signatures |
| `servermanagement/` | Server Management: the wizard (`flow`), its command line (`cli`), its MCP server (`mcpserver`), the jobs all three run (`native`, `jobs`), its own updater (`update`), the release build of its Windows and Linux programs (`build-program.sh`) and the check of a release against this source (`verify-release.sh`) |
| `platforms/synology/` | The DSM 7 and DSM 6.2 package sources and `build-spk.sh` |
| `core/provision/provision.sh` | The provisioner every Linux install runs: the service account, the systemd units, the root updater |
| `platforms/linux/` | The one-line Linux installer's template (`install.sh.in`) and its generator (`build-installer.sh`); the release build (`build-server.sh`) and the check of a release against this source (`verify-release.sh`) |
| `docs/` | The HTTP API reference, the configuration, the security model, what Server Management does on a box, the network calls, this page, and reproducible builds |

## Build

Go 1.27.5 or newer, the `go` line of `server/go.mod`: older 1.27 releases build a server whose
standard library carries known vulnerabilities (net/http, mime/multipart, encoding/json, crypto/tls,
crypto/x509, html/template).

```sh
git clone https://github.com/hyperdrophq/hyperdrop-server.git
cd hyperdrop-server/server
go build -o hyperdrop-server .
go vet ./... && go test ./...
```

HyperDrop's releases are built with `platforms/linux/build-server.sh OUTDIR`, which pins the Go
toolchain and every build setting so the same source always builds the same bytes
([`docs/reproducible-builds.md`](reproducible-builds.md)). It also passes
`-X main.official=true`, which lets a server install newer releases on its own ([Release check](network-calls.md#release-check)); a build without it never replaces itself.

Server Management, with the Go 1.27.5 or newer that `servermanagement/go.mod` names:

```sh
cd hyperdrop-server/servermanagement
go vet ./... && go test ./...
./build-program.sh out linux-amd64     # or windows-amd64, linux-arm64; no target builds all seven
./build-mac.sh                         # on a Mac with Xcode's command line tools: the app, for this Mac
```

`build-program.sh` is the build HyperDrop's releases run for the Windows and Linux downloads, with
every setting pinned. `build-mac.sh` writes `.build/HyperDrop Server Management.app` with an ad hoc
signature and installs nothing.

## Run it locally

To run a server, use the [published image](docker.md). `server/Dockerfile` builds one from your
checkout for development. From the repository root:

```sh
docker build -f server/Dockerfile -t hyperdrop-server:dev .
docker run -e HYPERDROP_ADMIN_PASSWORD=change-me -e HYPERDROP_ALLOW_PRIVATE=1 \
  -e HYPERDROP_PUSH_RELAY= -e HYPERDROP_SERVER_RELEASES= \
  -p 127.0.0.1:8081:80 -v hyperdrop-data:/data hyperdrop-server:dev
```

The image runs as uid 10001. A volume an older (root) image created needs
`docker run --rm -v hyperdrop-data:/data alpine chown -R 10001:10001 /data` once.

`HYPERDROP_ADMIN_PASSWORD` stays in the container's configuration, where `docker inspect` shows
it to anyone who can run it. On a server where others can, give the first password as a file
instead: `HYPERDROP_ADMIN_PASSWORD_FILE` naming a file uid 10001 can read, a Docker or Compose
secret such as `/run/secrets/admin_password` included. The server reads it only on the first
boot of an empty volume and removes it when it can.

`HYPERDROP_ALLOW_PRIVATE=1` with no `HYPERDROP_DOMAIN` is the development mode: plain HTTP on one
origin, no certificate. It does not exercise the separate files origin, so anything that depends on it (an uploaded `.html`
rendered by `/view`, the sandbox CSP) needs a real domain to test. The two empty variables turn
off push notifications and the daily release check ([network calls](network-calls.md)).

A production server needs a domain whose `A` record points at it (`HYPERDROP_DOMAIN`, plus a
`files.` record beside it) and its public IPv4 in `HYPERDROP_IP` (or `HYPERDROP_BEHIND_NAT=1`
behind a router that forwards its ports), and listens on 80 and 443. Every setting is an environment variable,
listed in [`docs/configuration.md`](configuration.md#environment-variables).

## Build the Synology package

```sh
platforms/synology/build-spk.sh <output directory>
```

builds one `.spk` per DSM generation and CPU family listed in `platforms/synology/arches.tsv`.

## Generate the one-line installer

The supported installs ([Server Management](https://gethyperdrop.com/downloads/server-management/),
the one-line Linux installer and the Synology package) install HyperDrop's official release builds.
The one-line installer checks each download against the SHA-256 it carries, and every later update
over the API installs only once the binary already installed verifies the new one's release signature.

The one-line installer (`curl -fsSL https://gethyperdrop.com/install.sh | sudo sh`) is generated
from files this repository carries: `platforms/linux/install.sh.in` with `core/provision/provision.sh` embedded
verbatim, the same provisioner Server Management uploads over SSH, and the SHA-256 of each
architecture's download taken from the newest entry of the server manifest. The installer
downloads that release and refuses a binary whose checksum does not match; it does not check the
release signature, which the installed binary checks on every later update. To generate one from
this tree:

```sh
curl -fsSLO https://gethyperdrop.com/downloads/server/releases.json
platforms/linux/build-installer.sh --manifest releases.json --out install.sh
```
