# Reproducible builds

Every HyperDrop server release tagged in this repository rebuilds, byte for byte, into the Linux
binaries gethyperdrop.com publishes. So you can check that the server you download, or the one
already running on your box, is built from this source and nothing else. No key or account is
needed: the check compares SHA-256 sums.

## What it shows

- **The published binary is this source.** Each release tag (`v1.1.1` and so on) is the source the
  release was built from, and building it with `platforms/linux/build-server.sh` gives the same
  bytes as `hyperdrop-server-<version>-linux-<arch>.gz` on the
  [server page](https://gethyperdrop.com/downloads/server/), uncompressed.
- **The release signature names that binary.** Each download has a `.sig` beside it, the release
  signature a server checks before it installs an update (see
  [`docs/security.md`](security.md#updates)). It names the SHA-256 of the uncompressed binary, so
  the three sums (built, downloaded, signed) must be the same.
- **Your server runs it.** Every Linux install (Server Management, the one-line installer, Update
  Server in the apps and the server's own automatic update) installs that published binary at
  `/usr/local/bin/hyperdrop-server`, so its SHA-256 is the release's.

A tag is pushed only after the release's own source has been rebuilt and compared with the
signatures it published (below), so a tag that exists is one that rebuilds.

Not covered: the Synology packages (`.spk`, an archive with timestamps of its own, built without
the official stamp), the HyperDrop apps and the command line, which are not in this repository,
and releases older than the first tag, which were built with a version-control stamp naming a
commit that is not public. Server Management's Windows and Linux programs are covered by a check
of their own, [below](#server-management).

## Check a release

From 1.15 the Linux and Synology binaries contain a signed web client. The build reads the exact
release recorded in `server/internal/webapp/pin.json`. It downloads that version from
gethyperdrop.com at build time if the release file is absent. For an offline build, set
`HYPERDROP_WEB_ARCHIVE` to its absolute path. A different archive fails signature verification.
The web client is a separately distributed build input. Its source is outside this repository.

You need Go 1.21 or newer (the build fetches the exact toolchain it pins, below), `curl`, `gzip`
and `sha256sum` or `shasum`.

```sh
git clone https://github.com/hyperdrophq/hyperdrop-server.git
cd hyperdrop-server
git checkout v1.1.1
platforms/linux/verify-release.sh 1.1.1
```

It builds both architectures, downloads the release and prints, for each architecture, the sum
of the binary built here, of the one published and the one the signature names, then `sums MATCH`
or `sums MISMATCH`. It also checks the release signature under the release keys, with the
server's own `verify-update`, for the architecture of the machine it runs on (an Apple silicon Mac
or an ARM64 Linux box checks arm64, an Intel or AMD one amd64), and says that the other
architecture's signature was not checked there. It exits 0 only when every sum matches and every
signature it checked is valid.

## Check your own server

On the box, see which version it runs and compare the installed binary:

```sh
/usr/local/bin/hyperdrop-server version
platforms/linux/verify-release.sh --installed /usr/local/bin/hyperdrop-server <that version>
```

Or run the check on another machine and compare its sums with `sha256sum
/usr/local/bin/hyperdrop-server` on the box.

## What the build pins

`platforms/linux/build-server.sh OUTDIR [amd64|arm64]` is the build HyperDrop's release runs. It
fixes everything that changes the bytes rather than taking it from the machine:

- the Go toolchain: exactly the version the `go` line of `server/go.mod` names, through
  `GOTOOLCHAIN` (an installed go 1.21 or newer downloads it from the Go project when it differs);
- `CGO_ENABLED=0`, `GOOS=linux`, `GOARCH`, `GOAMD64=v1`, `GOARM64=v8.0`, `GOFIPS140=off`,
  `GOWORK=off` (no Go workspace outside the checkout can replace a module), and an empty `GOFLAGS`
  and `GOEXPERIMENT`;
- `go build -trimpath -buildvcs=false -ldflags '-s -w -X main.official=true'`: no file paths of
  the machine that built it and no version-control stamp, so any checkout of the same source
  builds the same bytes. `main.official` marks a HyperDrop release, the only kind that installs
  newer releases on its own.

The same source builds the same binary on Linux or macOS, on amd64 or arm64. The `.gz` beside it
is not compared: gzip implementations differ.

## How a release is tagged

The release is built in HyperDrop's main repository with this same script, signed there (the
signing key never leaves the release machine) and published on gethyperdrop.com. When this
repository is next published, the commit that added the release's signatures is exported here and
rebuilt with `build-server.sh`, and each release signature must verify, under the release keys,
over the binary just built. Only when every architecture verifies is that tree pushed as the tag
`v<version>`; otherwise no tag is pushed and the publish fails. The tagged commit's message records
that rebuild: the Go version and the SHA-256 of each uncompressed binary built, which are the sums
the release signatures name (the download page lists the `.gz` files' own) and the ones
`verify-release.sh` should reproduce (`git log -1 v<version>`, or the
tag's page on GitHub). The first tags, `v1.1.1` and `v1.2.0`, predate that record and carry none. Every later publish rebuilds the
existing tag the same way and fails if it no longer reproduces the release. Before every publish, the project's CI also checks that this
repository's tree builds the same binaries as the main repository's.

## Server Management

Server Management is the app that installs the server on your box over SSH, so its downloads can
be checked the same way: every release tagged `server-management-v<version>-<build>` rebuilds,
byte for byte, into the program inside each Windows and Linux download on the
[Server Management page](https://gethyperdrop.com/downloads/server-management/).

### What is compared

The program, not the file around it. A zip, a `.deb` and an `.rpm` carry timestamps, and an `.rpm`
a package signature, so their own bytes differ from one build to the next. The program inside does
not. There are seven:

| Target | The download it is inside |
|---|---|
| `windows-amd64` | `server-management-<version>-<build>-windows-amd64.zip` (`hyperdrop-server-management.exe`) |
| `linux-amd64`, `linux-arm64` | `server-management-<version>-<build>-linux-<arch>.zip` |
| `linux-amd64-deb`, `linux-arm64-deb` | `hyperdrop-server-management_<version>-<build>_<arch>.deb` (`/usr/bin/hyperdrop-server-management`) |
| `linux-amd64-rpm`, `linux-arm64-rpm` | `hyperdrop-server-management-<version>-<build>.<arch>.rpm` (the same path) |

A packaged program differs from the zip's by one linked string, the package format, which stops a
copy the package manager owns from replacing itself.

Each tagged release publishes, beside the downloads, a signature of each of the seven programs:
`server-management-<version>-<build>-<target>.program.sig`, an Ed25519 signature over the
program's SHA-256 under the Server Management release keys in `core/serversig`
(`ManagementKeys`). The three things compared are the program built from the tag, the program
taken out of the download, and the program that signature names.

Nothing else in a download is compared: not the README, not a package's control data. The
packages carry no install scripts (`servermanagement/linux/nfpm.yaml`), and the reader refuses a
package that names the program's path twice or makes it anything but a regular file, so the
program read is the one the package installs.

**The Mac app can be built from this source but not compared byte for byte with the download: it
links C code for its window and carries Apple's signature and notarization.** Only its publisher
can make those bytes. What you can do on a Mac is build the app yourself
(`servermanagement/build-mac.sh`) and run your own build, or run the Linux or Windows program,
which is checkable.

Releases before the first `server-management-v` tag publish no program signatures and cannot be
checked; `verify-release.sh` says so.

### Check a release

From 1.15 the Linux and Synology binaries contain a signed web client. The build reads the exact
release recorded in `server/internal/webapp/pin.json`. It downloads that version from
gethyperdrop.com at build time if the release file is absent. For an offline build, set
`HYPERDROP_WEB_ARCHIVE` to its absolute path. A different archive fails signature verification.
The web client is a separately distributed build input. Its source is outside this repository.

You need Go 1.21 or newer (the build fetches the exact toolchain it pins), `curl` and `sha256sum`
or `shasum`. Nothing else: the script takes the program out of a zip, a `.deb` or an `.rpm` with
Go code in this repository (`servermanagement/programfile`), so no unpacking tool is needed. Run
it on Linux or macOS; it checks the Windows program from there too.

```sh
git clone https://github.com/hyperdrophq/hyperdrop-server.git
cd hyperdrop-server
git checkout server-management-v<version>-<build>
servermanagement/verify-release.sh <version>-<build>
```

It builds the seven programs, downloads each release file and its program signature, and prints
for each target the SHA-256 of the program built here and of the one inside the published file,
then one line per target: `same bytes`, `DIFFERENT`, or `SIGNATURE INVALID` (the bytes match but
the published signature does not verify under the release keys). Name targets after the release
to check only some (`servermanagement/verify-release.sh <version>-<build> linux-amd64-deb`); it
then ends with `not checked` for each target left out, and always for the Mac app. It exits 0
only when every target asked for is the same bytes under a valid signature, 1 when one is not
or the release publishes no program signatures, 2 for a wrong command line, a checkout of
another release or a missing tool, and 3 when a file could not be fetched. A 2, a 3, or a build
that fails on your machine says nothing about the release.

### Check the copy you already have

Compare its SHA-256 with the sum the tag's commit message records for your download
(`git log -1 server-management-v<version>-<build>`, or the tag's page on GitHub):

```sh
sha256sum /usr/bin/hyperdrop-server-management          # a .deb or .rpm install
sha256sum ./hyperdrop-server-management                 # the program from a zip
```

Or check one file you downloaded against its published signature, without building anything:

```sh
cd servermanagement
go run ./cmd/verify-program -archive <the download> <its .program.sig>
```

A valid signature says HyperDrop released that program, not which release it is: take the
`.program.sig` from the download page, beside the download it names, and compare the sum it
prints with the one the tag's commit message records.

### What the build pins

`servermanagement/build-program.sh OUTDIR [TARGET...]` is the build HyperDrop's release runs for
these seven programs. It pins what `build-server.sh` pins: the Go toolchain of
`servermanagement/go.mod`'s `go` line through `GOTOOLCHAIN`, `CGO_ENABLED=0`, `GOAMD64=v1`,
`GOARM64=v8.0`, `GOFIPS140=off`, `GOWORK=off`, an empty `GOFLAGS` and `GOEXPERIMENT`, and
`go build -trimpath -buildvcs=false -ldflags '-s -w'` (plus
`-X hyperdrop/servermanagement.Package=deb` or `rpm` for a packaged program). The same source
builds the same programs on Linux or macOS, on amd64 or arm64.

### How a Server Management release is tagged

As a server release is. The release is built in HyperDrop's main repository with
`build-program.sh`, each program is signed there, and the downloads and the seven program
signatures are published on gethyperdrop.com. When this repository is next published, the commit
that added those signatures is exported here and rebuilt with `build-program.sh`, and each
program signature must verify, under the release keys, over the program just built. Only when all
seven verify is that tree pushed as the tag `server-management-v<version>-<build>`, with the Go
version and the seven sums in its commit message; otherwise no tag is pushed and the publish
fails. (When the release commit's own export cannot pass this repository's checks, the tree
tagged is that of a later commit that descends from it, and it must build the programs the
release commit's signatures name.) Every later publish made while
that release is the newest rebuilds its tag the same way. Before every publish the
project's CI also checks that this repository's tree builds the same seven programs as the main
repository's.
