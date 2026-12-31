# Configuring and running the server

`hyperdrop-server` is one static binary. Everything it needs to know about where it runs comes
from environment variables; everything it learns at runtime (accounts, shares, its domain, its
certificates) lives in its data directory. This page lists every variable the server reads, the
layout of the data directory, the ports, the operator subcommands, and what the Linux installer
and the Synology package set up.

The HTTP API is described in [`docs/api.md`](api.md) and the security model in
[`docs/security.md`](security.md).

## The three ways to boot

The server decides its mode from the environment when it starts, and refuses to start on a
combination that cannot work, with a message naming the variable to fix:

- **A public IPv4.** `HYPERDROP_DOMAIN` (or `HYPERDROP_DDNS_NAME`) plus `HYPERDROP_IP`, the box's
  own public IPv4. The server orders one Let's Encrypt certificate covering `<domain>` and
  `files.<domain>` and a separate one for the IP address, and serves HTTPS on
  `HYPERDROP_HTTPS_ADDR`.
- **Behind NAT.** `HYPERDROP_DOMAIN` (or `HYPERDROP_DDNS_NAME`) plus `HYPERDROP_BEHIND_NAT=1` and no
  `HYPERDROP_IP`: a router forwards public port 443 (and 80) to this box. There is no address to
  certify; ACME decides whether the box is reachable.
- **Development.** `HYPERDROP_ALLOW_PRIVATE=1` and no domain: plain HTTP on `HYPERDROP_HTTP_ADDR`,
  both origins collapsed onto one, no certificate. This mode does not exercise the separate files
  origin (see [`docs/security.md`](security.md#two-origins)), so it is for local development only.

A domain is required in every other case. Uploaded bytes are served from `files.<domain>`, a
second origin, and an IP address or a second port cannot be split that way (cookies ignore
ports). Both `<domain>` and `files.<domain>` need an `A` record pointing at the server.

## Environment variables

Every variable the server reads. Unset and empty mean the same thing unless the row says
otherwise.

| Variable | Meaning | Default |
|---|---|---|
| `HYPERDROP_DATA` | The data directory (below). | `/data` |
| `HYPERDROP_DOMAIN` | The domain the server serves. Share pages, the API and the password form answer on it; uploaded bytes answer on `files.<domain>`. Lowercase, LDH labels, at least two labels. Required unless `HYPERDROP_DDNS_NAME` or `HYPERDROP_ALLOW_PRIVATE=1` is set. Read at boot as a seed: a domain changed at runtime with `PUT /api/domain` is stored in the data directory and wins over this value on later boots. | unset |
| `HYPERDROP_DDNS_NAME` | A free `<name>.hyperdrop.link` address the server claims from the names service at boot, in place of `HYPERDROP_DOMAIN` (setting both refuses to start). 5 to 32 characters of lowercase letters, digits and hyphens. A claim that fails does not stop the boot: the server serves over its IP and `GET /api/ddns` explains why. | unset |
| `HYPERDROP_IP` | This server's public IPv4. Required with a domain unless `HYPERDROP_BEHIND_NAT=1`; a value that is not a public IPv4 refuses to start (IPv6 is not accepted). It is the reference point for "does the domain point here" and gets a certificate of its own, so the server answers HTTPS on its address before DNS has moved. It is never the server's identity: links name the domain. | unset |
| `HYPERDROP_BEHIND_NAT` | `1`: a domain without `HYPERDROP_IP`, for a box behind a router that forwards 443 (and optionally 80). Also starts the reachability probe reported by `GET /api/domain` (`nat`, `ports`). A set `HYPERDROP_IP` that is not public still refuses to start. | unset |
| `HYPERDROP_ALLOW_PRIVATE` | `1`: development mode (above) when no domain is set. It also allows plain `http` for `HYPERDROP_PUSH_RELAY` and for `HYPERDROP_NAMES_URL` to any host, and is required by `HYPERDROP_WEB_DEV_DIR`, `HYPERDROP_WEB_DEV_KEYS`, `HYPERDROP_COMPANY_LOGIN_DEV_KEYS` (which an official build never takes) and `HYPERDROP_SLACK_ENDPOINTS`. It also lets a company login reach an identity provider at any address over `https` or plain `http`, an Okta, Keycloak, authentik or OpenID Connect login take an `http://` issuer, and a SAML login an `http://` metadata address and sign-in address (`HYPERDROP_LOGIN_PRIVATE_HOSTS` below). | unset |
| `HYPERDROP_HTTP_ADDR` | The plain-HTTP listen address: the ACME HTTP-01 challenge, `/api/health`, `/.well-known/hyperdrop-names` and a redirect to HTTPS in HTTPS mode; the whole server in development mode. | `:80` |
| `HYPERDROP_HTTPS_ADDR` | The HTTPS listen address. Change both addresses only when the host already owns 80 and 443 (a Synology's own web server, say); the public ports at the router stay 80 and 443. | `:443` |
| `HYPERDROP_ADMIN_USER` | The first administrator's username, used on the first boot of a volume that has no administrator (3 to 32 of `a-z 0-9 . _ -`; anything else refuses to start). Ignored once any administrator exists. For the `resetadmin` subcommand it names the administrator to reset (or a new one to create beside the existing ones); empty there means the sole administrator. | `admin` |
| `HYPERDROP_ADMIN_PASSWORD` | The first administrator's password, read on the first boot of a volume with no administrator, for a server started by hand or in a container. A volume with no administrator and no password refuses to start. Removed from the process environment after the first-boot check, whether or not it was used. The `resetadmin` subcommand does not read it. | unset |
| `HYPERDROP_ADMIN_PASSWORD_FILE` | A file holding that password, read in its place when the file exists. The installer and the Synology package use it so the password never enters a unit file or the server's environment. The server removes the file once the volume has an administrator, whether it created one from the file or found one already there (the log then says the seed was ignored). Only a volume with no administrator fails to boot on a seed it cannot read. The `resetadmin` subcommand reads the password it sets from this file too, byte for byte, and removes it. | unset |
| `HYPERDROP_PASSWORD_FILE` | Read only by the `setpassword` subcommand: a file holding the password it sets, byte for byte, which it removes once read, whatever the outcome. | unset |
| `HYPERDROP_AUTO_UPDATE` | Whether a NEW volume installs each release on its own: unset, empty, `1`, `on` or `true` turns automatic updates on; `0`, `off` or `false` leaves them off (a server of contract 1.11 or older reads unset as off, so the provisioner always writes `1` or `0`). Read only on the boot that creates the volume's first administrator, which records the choice before the administrator exists; a volume that already has an administrator keeps its switch, so neither an update nor a reinstall changes it. Any other value refuses to start. Afterwards an administrator turns the switch in the apps (`PATCH /api/server/settings`), and the box's owner with the `auto-update` subcommand. | unset (on for a new volume) |
| `HYPERDROP_AUDIT_LOG` | Whether a NEW volume starts with the audit log on: unset, empty, `1`, `on` or `true` turns it on; `0`, `off` or `false` leaves it off (as `HYPERDROP_AUTO_UPDATE` does; a server of contract 1.10 or older reads unset as off). Read only on the boot that creates the volume's first administrator, which records the choice before the administrator exists, and the log's first entry, `audit-on`, then names the system; a volume that already has an administrator keeps its switch, so an update never turns the log on. Any other value refuses to start. Afterwards an administrator turns the switch in the apps (`PATCH /api/server/settings`), and the box's owner with the `audit-log` subcommand. | unset (on for a new volume) |
| `HYPERDROP_DISK_RESERVE` | Unset, the server keeps a flat 1 GiB of the disk free for the system (at most a quarter of the disk). Set, a percent of the disk instead, 0 to 90 (anything else refuses to start): the reserve is then the larger of this percentage and 1 GiB on a disk over 4 GiB, and `0` keeps no reserve; uploads are still admitted against the free space, and strangers' uploads and each account's together still hold at most half of it. An upload that would dip into the reserve, or a write with only 5% of the filesystem's inodes left, is refused `507 no-space`. | unset (1 GiB) |
| `HYPERDROP_ABANDONED_UPLOAD_TTL` | How long after its last byte an interrupted upload is abandoned: its staged part and its pending file entry are removed, and a share left with nothing goes with them. A Go duration (`45m`, `12h`); an unparseable or non-positive value is ignored, so a typo cannot turn the sweep off. | `3h` |
| `HYPERDROP_LIVE_SHARE_GRACE` | How long a live share outlives its sharer's connection before its links stop answering. A Go duration; an unparseable or non-positive value is ignored. | `5m` |
| `HYPERDROP_LINKED_ROOTS` | Colon-separated directories a linked share may serve from, each named by its own base name. Two roots with one base name refuse to start. See [`docs/api.md` § Linked shares](api.md#linked-shares). | unset |
| `HYPERDROP_LINKED_SCAN` | Colon-separated parent directories whose readable top-level subdirectories each become a root named after itself. A name starting with `.`, `@` or `#` is skipped, and a name `HYPERDROP_LINKED_ROOTS` already uses wins. Re-scanned at most once a minute, so a folder created later becomes shareable without a restart. | unset |
| `HYPERDROP_TRUSTED_PROXIES` | Comma-separated addresses or CIDR prefixes of TCP pass-through proxies whose PROXY protocol header (v1 or v2) the HTTPS listener believes, so the per-address lockouts, the load guard's address limits and the visitor counts see each visitor's real address. A listed peer must send the header on every connection; an unlisted peer that sends one is refused. Nothing is trusted implicitly, loopback included (list an on-box proxy as `127.0.0.1`). Port 80 never speaks PROXY. A malformed entry or a catch-all (`0.0.0.0/0`, `::/0`) refuses to start. Unset or empty lists no proxy, so every header is refused, and a refused header is reported as the health reason `proxy-header`. | unset (every PROXY header refused) |
| `HYPERDROP_CHANNEL` | The install manager that owns the binary, reported as `channel` by `GET /api/health`. `synology` means Package Center: the update route refuses and clients send the admin there. It also sends the log to the log file alone instead of the file and stderr. | unset |
| `HYPERDROP_PLATFORM` | The package family, reported as `platform` by `GET /api/health` when it is `dsm7` or `dsm6` (the Synology package sets it from the DSM major version); other values are not reported. | unset |
| `HYPERDROP_STATUS_FILE` | A small JSON file the server keeps current (version, start time, the last startup refusal, the proxies seen and any PROXY headers from public addresses, stored files missing from disk, whether the outside port check reached it, an address change still waiting, a served domain with no certificate yet), written only when its content changes. The Synology package sets it so its settings page can read it while the server is stopped. | unset |
| `HYPERDROP_ADDRESS_REQUEST` | A one-line file asking for an address change, `free <name>` or `domain <fqdn>`, which the Synology package writes from its wizard while the server may be stopped. The server reads it after boot and then every 10 minutes, and switches only once the new address is proven: an own domain when it and `files.<domain>` resolve to this server's public IPv4, a free name when it is approved and published. Meanwhile the old address serves and the wait is the health reason `address-pending`. A request it will not carry out (malformed, not a regular file, or a different free name) is deleted and reported in the status file. An address change made in the app replaces a waiting request. | unset |
| `HYPERDROP_CONF` | The Synology package's settings file, whose `HYPERDROP_DOMAIN` and `HYPERDROP_DDNS_NAME` lines the server keeps naming its current address (at boot and on every address change, whichever path made it): a free name is `HYPERDROP_DDNS_NAME=<name>` with `HYPERDROP_DOMAIN` empty, an own domain the reverse. Every other line is left as it is; a file that is not a regular file of its own is left alone, with a log line. | unset |
| `HYPERDROP_UPDATE_DIR` | The directory `POST /api/server/update` and the self-updater stage a new binary in, which the root-owned updater unit watches (below). Unset turns the update route off and `GET /api/health` reports no `updateOverAPI`. | unset |
| `HYPERDROP_SERVER_RELEASES` | The directory whose `releases.json` (the server release manifest) the server reads 2 to 32 minutes after boot and then about once a day, to remind its admins of a newer release and, on an official build, to install it. An absolute `https` URL without credentials, query or fragment (plain `http` only to a loopback host). Set and empty turns the check off; a malformed value also turns it off, with a log line. | `https://gethyperdrop.com/downloads/server/` |
| `HYPERDROP_WEB_ARCHIVE` | Build time only. Absolute path to the pinned signed web archive for an offline build. Has no effect on a running server. See [reproducible builds](reproducible-builds.md). |
| `HYPERDROP_WEB_RELEASES` | Directory for independent web updates, used only after opt-in. Unset uses the sibling web directory of `HYPERDROP_SERVER_RELEASES` if configured. Empty or invalid disables independent checks. The included client remains available offline. | `https://gethyperdrop.com/downloads/web/` |
| `HYPERDROP_WEB_DEV_DIR` | An absolute path to a directory `/app` serves unsigned in place of any installed bundle, for developing the web client. Honoured only with `HYPERDROP_ALLOW_PRIVATE=1`: set without it, a relative path, or a path that is not a directory refuses to start. | unset |
| `HYPERDROP_WEB_DEV_KEYS` | Comma-separated base64 Ed25519 public keys trusted beside the web release keys for a bundle's signature, for testing a development build of the web client. Honoured only with `HYPERDROP_ALLOW_PRIVATE=1`: set without it, or a key that is not a 32-byte Ed25519 public key, refuses to start. | unset |
| `HYPERDROP_COMPANY_LOGIN_DEV_KEYS` | **Tests only.** Comma-separated base64 Ed25519 public keys accepted beside the built-in ones on a company login unlock code, read by the server and by `hyperdrop-server company-login unlock` and `status`, so a test server can be unlocked with a code its own key signed. An official build, the released binaries (built with `-X main.official=true`), never honours it: with the variable set the server refuses to start and both commands exit 1, saying an official build takes no development unlock keys. A build of your own from this source is not official and can trust your own key; there it is honoured only with `HYPERDROP_ALLOW_PRIVATE=1`: set without it, or a key that is not a 32-byte Ed25519 public key, refuses to start. | unset |
| `HYPERDROP_SLACK_ENDPOINTS` | **Tests only.** A base URL every Slack endpoint of the company login (the sign-in, its signing keys and the Web API) is placed under, at Slack's own paths, with the base itself as the ID tokens' issuer: the fake Slack `server/cmd/hyperdrop-fakeslack` serves them. An `http` or `https` URL with no credentials, query or fragment. Honoured only with `HYPERDROP_ALLOW_PRIVATE=1`: set without it, or malformed, refuses to start. The server logs `Slack endpoints overridden for testing: <url>` at startup. | unset (Slack itself) |
| `HYPERDROP_SLACK_REDIRECT_BASE` | **Tests only.** The origin a company login's callback address and the setup's sign-in links are built on in place of `https://<domain>`, for a test server reached at an address of its own (`http://localhost:18085`). An `http` or `https` origin with no path. Honoured only with `HYPERDROP_SLACK_ENDPOINTS`: set without it, or malformed, refuses to start. | unset |
| `HYPERDROP_ROSTER_RECHECK_EVERY` | **Tests only.** A Go duration (`2s`) that is both how often the company login's membership recheck runs, its first pass included, and how old a person's last answer from the directory may be before they are asked again, in place of 5 minutes and 4 hours. Honoured only with `HYPERDROP_SLACK_ENDPOINTS`: set without it, or not a duration of at least `1s` (a shorter one would run the loop back to back), refuses to start. | unset |
| `HYPERDROP_LOGIN_PRIVATE_HOSTS` | Comma-separated host names, matched exactly and without case or port, that a company login may reach at a private address: the issuer of a Google Workspace, Microsoft Entra ID, Okta, Keycloak, authentik or OpenID Connect login, or the metadata address of a SAML login (such as ADFS), on the company's own network. Such a login fetches the issuer's discovery document, its signing keys and its token endpoint, or the SAML metadata address (when the login's details are saved and every day after), and follows their redirects, over `https` only, with no proxy, resolving each host itself and dialling only its public addresses (not loopback, private, link-local, shared `100.64.0.0/10`, multicast, unspecified, `0.0.0.0/8`, `192.0.0.0/24`, benchmarking `198.18.0.0/15`, documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`), reserved `240.0.0.0/4`, broadcast, site-local `fec0::/10`, discard `100::/64`, or an IPv6 transition prefix, refused whole whatever address it embeds: NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32` and IPv4-compatible `::/96`), at most 3 redirects, 5 seconds a request and 1 MiB an answer (2 MiB for SAML metadata). A listed host may resolve to any address and is still reached over `https`. A SAML login's sign-in address is opened by the browser, never by the server, and needs no entry; metadata pasted as a document needs none either. Read when the server starts. | unset |
| `HYPERDROP_PUSH_RELAY` | The relay push notifications are sent through (see [`docs/api.md` § Push notifications](api.md#push-notifications)): an `https` origin with no path, query, fragment or credentials (`http` only with `HYPERDROP_ALLOW_PRIVATE=1`). Set and empty turns push off; a malformed value also turns it off, with a log line. | `https://api.gethyperdrop.com` |
| `HYPERDROP_TWO_FACTOR_EXEMPT` | One username that never owes a second factor: an administrator so named uses the server without enrolling and signs in with its password while it has none; a factor it does enrol is still asked for. Logged when the server starts. Meant only for a server an app store's reviewer signs in to, who cannot answer a second factor. | unset |
| `HYPERDROP_NAMES_URL` | The names service a free name is claimed and kept current through, and which dials the server's ports back from outside: an absolute `https` URL without credentials, query or fragment (`http` only to a loopback host, or anywhere with `HYPERDROP_ALLOW_PRIVATE=1`). The name's bearer token travels on every request, so a malformed value refuses to start. | `https://api.gethyperdrop.com` |
| `HYPERDROP_DDNS_ALLOW_PRIVATE` | `1` lets a custom DDNS recipe that asks for it (`allowPrivate`) send requests to private and reserved addresses. Without it such a recipe is refused when saved, and a stored one only reaches public addresses. | unset |
| `HYPERDROP_ACME_EMAIL` | The ACME account email. | unset |
| `HYPERDROP_ACME_CA` | An ACME directory URL in place of Let's Encrypt (its staging environment, or a private CA in tests). | Let's Encrypt |
| `HYPERDROP_ACME_CA_CERT` | PEM of a private ACME CA's TLS certificate, trusted for the ACME connection (tests against a local CA). Invalid PEM refuses to start. | unset |

## Ports

| Port | Serves |
|---|---|
| 443 (`HYPERDROP_HTTPS_ADDR`) | HTTPS for `<domain>`, `files.<domain>` and the public IPv4: every page, the API and every byte. TLS 1.2 or newer, HTTP/2 offered. |
| 80 (`HYPERDROP_HTTP_ADDR`) | The ACME HTTP-01 challenge, `GET /api/health`, `GET /.well-known/hyperdrop-names`, and a `308` to HTTPS for everything else. A request already addressed to the domain or its files origin keeps that name; any other host goes to the domain. |

Both must be reachable from the internet for certificates to issue (HTTP-01 on 80). The server
sets no whole-request timeout, so a long upload or download runs as long as it needs; request
headers must arrive within 10 seconds, and a request body is cut off when it stalls (see
[`docs/api.md` § Conventions](api.md#conventions)). A zip read below 16 KiB/s, and while connections
are short a response the client has taken nothing of for 5 seconds, is cut.

## The data directory

Everything the server keeps lives under `HYPERDROP_DATA`. Back up the whole directory; the
database alone opens no sealed value (see [`docs/security.md`](security.md#what-leaks-when)).

| Path | What it holds |
|---|---|
| `hyperdrop.db` | The SQLite database (WAL mode, `synchronous=FULL`): every account, token, share, file entry, folder, scheduled change, linked-share source and filter, gallery record, visitor row, push registration and the change journal. Its schema stamp is `PRAGMA user_version`. |
| `secret` | The volume secret: 32 random bytes, created on first boot (mode 0600). It is the server's identity (`serverID`), the key of every access cookie and the key every sealed value is derived from. A file that exists but cannot be read, or holds fewer than 32 bytes, refuses the boot rather than being replaced. Losing it makes clients refuse the server as a different install and leaves every sealed value unopenable. |
| `shares/<id>/files/<relpath>` | One plain file per committed upload, at the path the client sent. Nothing is deduplicated. |
| `shares/<id>/parts/` | Uploads in flight: `<sha256(relpath)>.part` and its `.ranges` sidecar. Never served. |
| `shares/<id>/poster.jpg`, `poster.slug`, `thumbs/<slug>.jpg` | A share's preview frame and gallery tiles: decoration, never file entries. |
| `domain` | The domain the server serves, as set at boot or changed through the API. |
| `ddns` | The free name's state and its bearer token, and a custom DDNS recipe with its provider credentials (mode 0600). |
| `forwards` | The address the server last left and still forwards: an old free name with its bearer token, or an old own domain with the custom DDNS recipe and provider credentials it kept (mode 0600). |
| `certmagic/` | Certificates, keys and ACME account data. |
| `logs/server.log` | The server's own log, rotated at 10 MB with ten files kept. Read with `hyperdrop-server logs` or `GET /api/admin/log`. |
| `backups/hyperdrop-<UTC time>.db` | A copy of the database (`VACUUM INTO`, which holds only the database's current content, checked with `quick_check` before it replaces anything) taken once a day by the housekeeping pass and before an update over the API; the newest three are kept. A database that fails its integrity check at boot is moved aside and the newest backup that passes is restored. |
| `check-owed` | Present after a backup's copy failed its check, which means the live database's pages are damaged; the older copies are kept, and a boot whose integrity check passes removes it. A server systemd runs exits when the daily copy fails, so the start that follows runs the check, unless its own boot ran the check and no copy has passed since. |
| `clean-close.json` | Two shapes. Written when the server stops cleanly: the database file's size, modification time and inode; the next start removes it before it opens the database and, when the file still matches and no `check-owed` is present, skips the boot's integrity check, and its repairs too when the same build closed it. While the server runs, the same file is its open record: a random run token the database also holds, the kernel's boot id, the device under the data directory, the inodes of the database file and of `stage-shares`, and how many stops in a row left no clean close. A start that finds an open record knows the server stopped without closing. When the kernel's boot id is unchanged, only the server process stopped (a crash, a kill, an out-of-memory kill): the database's log is replayed and the file is not checked, because a process cannot lose writes the kernel holds. When the boot id differs (a power cut, a kernel crash), cannot be read (always the case on a system other than Linux and macOS), the database file or `stage-shares` is no longer the file the record names (a restore that writes files anew), or the third stop in a row left no clean close, the whole file is checked before the server answers. **After restoring a data directory by hand, delete `clean-close.json` before starting the server**: a restore that overwrites the database in place, from a copy taken since the server last started and with the machine up since, cannot be told from the file the server left. **Not caught at start**: a disk that loses power or is unplugged while the machine stays up. The boot id is unchanged, so the check is skipped although writes may be lost; the daily backup's check finds the damage within a day. Keep the data directory on a disk that goes down with the machine. |
| `serving.lock` | Empty, never removed. The running server holds an exclusive lock on it (`flock`). A second server started on the same data directory is not refused, but it checks the whole database, writes no open record, and neither server leaves a record the next start would trust. Run one server per data directory. Where the filesystem gives no such lock, every stop without a clean close is checked at the next start. A network-mounted data directory (NFS, SMB/CIFS, 9p, virtiofs, FUSE, Ceph, AFS, Coda, NCP, Lustre, OCFS2, GFS2 on Linux; `nfs`, `smbfs`, `afpfs`, `webdav` on macOS; the data directory itself, or a `hyperdrop.db` or `shares` linked to such a mount) always runs the full check after a stop without a clean close: the lock there may not reach another host. |
| `stage-shares` | The shares that may hold an open publish (`stage/`), one id a line under a header naming the run. Appended and synced before a publish's directory is made, and rewritten to the shares that still hold one when it has grown far past their number. A start after the server process alone stopped visits only these shares before it answers; any other start that has no clean stop's record visits every share directory. |
| `replacing/` | One small file per upload that is replacing a stored file at this moment, removed when it is done; normally empty. After a crash or a power cut the next start reads what is left there and makes sure each such path holds the bytes its database row describes, the new ones or the earlier ones. A file it cannot make right (a disk error) answers as not found, never with other bytes, until a later start or a new upload settles it. |
| `recovered.json` | Present for a week after a boot restored the database from a backup; `GET /api/usage` reports it as `db-recovered`. |
| `audit.db` | The audit log (contract 1.9), present once the log has been on (a server installed with contract 1.11 or later keeps it from its first boot unless its install chose off, `HYPERDROP_AUDIT_LOG`): its own SQLite file (WAL, mode 0600, its own schema stamp), never part of the daily backup and never opened by an older release. Its switch is the `audit_log` setting in `hyperdrop.db`. Entries past their retention are deleted every hour. To remove the record, turn the log off, stop the server and delete `audit.db`, `audit.db-wal`, `audit.db-shm` and, when present, `audit.db-gap` (what a shutdown could not write: a count and two times) ([what it records](api.md#what-the-audit-log-records)). |
| `web/` | The web client's installed bundles: `<version>-<build>/` per install, `current` naming the one `/app` serves; the one before it is kept and older ones are removed. |
| `update/` | Where a staged binary waits for the root updater (the Linux install sets `HYPERDROP_UPDATE_DIR` to it). |
| `admin-password.seed` | The installer's one-shot admin password seed, removed by the first boot or by `resetadmin`. |

**Schema.** A volume is served only at the schema stamp this binary knows (`metadb.SchemaVersion`).
A newer stamp refuses to start, so an older binary never misreads a newer volume; a stamp-0 file
that already holds tables is refused as a database this server did not create. A change the
previous release ignores (a nullable column, a table or index no statement of that release names)
is added at the same stamp by the serving process, so a rollback to the previous release still
serves the volume.

**Housekeeping.** One pass runs at startup and then every five minutes. It releases upload
reservations past their 15-minute life (a reservation's life restarts each time its share's
uploads have landed 64 MiB of new bytes since the last restart), applies scheduled password and expiry changes that are due,
deletes expired shares (rows first, then the directory), removes abandoned uploads, deletes shares
older than an hour that hold no committed file and show no recent upload activity (never a Receive Inbox, a linked share or a share
with a folder record), prunes change-journal rows older than 30 days and device-link rows a day after
their mint, runs `PRAGMA optimize` and takes the daily backup. At boot, before it listens, the server
also removes any `shares/<id>` directory no row names: the trace of a delete that crashed between
removing the rows and removing the directory.

## Operator subcommands

`hyperdrop-server <subcommand>` runs against `HYPERDROP_DATA` and exits without serving. The
installer runs them as the service account, so root never opens a file in a tree the service
controls.

| Subcommand | Does |
|---|---|
| `version` | Prints the version and exits; touches nothing. |
| `checkschema` | Opens the volume as it is (no recovery pass, nothing sealed) and runs the integrity check. Exit 0: this binary can serve it; 3: the volume is newer than this binary; 1: anything else. The installer runs it with the new binary before replacing a running server. In an empty directory it creates an empty database. |
| `checkdb` | The same check, printing `ok` on success. |
| `admins` | Prints each administrator's username, one per line (`--standing` adds a tab and `active`, `suspended` or `expired`; `--standing --long` adds the two fields `accounts --long` adds); prints nothing and creates nothing when there is no database. |
| `accounts` | Prints every account, one per line: username, role (`admin` or `user`), standing (`active`, `suspended` or `expired`) and two-factor (`on` or `off`), separated by tabs. `--long` adds the sign-in (`on`, or `off` when an administrator turned it off; the account's links keep working) and the company login the account signs in with (the login's label and the person's email, or `-` for none). Runs beside the running server; prints nothing and creates nothing when there is no database. |
| `resetadmin` | Sets the password of the administrator `HYPERDROP_ADMIN_USER` names (or the sole administrator) to the contents of the file `HYPERDROP_ADMIN_PASSWORD_FILE` names, which it removes once read, creating that administrator when the name is new, and signs out every device of that account. An administrator whose sign-in is off has it turned back on. Shares are kept. |
| `auto-update [on\|off]` | Prints `on` or `off`, or turns automatic updates on or off on the volume, as an administrator's switch does. Runs beside the running server, as the account that owns the data; send that server `SIGUSR1` (`systemctl kill --kill-whom=main --signal=SIGUSR1 hyperdrop`) and a switch turned on checks for a release at once. Creates nothing when there is no database (exit 1). |
| `audit-log on\|off\|status` | Turns the audit log on or off on the volume, as an administrator's switch does, or prints the switch; prints `on` or `off`. It stores the switch only and never touches the audit log's file (`audit.db`): a running server follows it within a minute, or at once on `SIGUSR1`, and records `audit-on` or `audit-off` as the operator's; a stopped one follows it at its next start. Runs beside the running server, as the account that owns the data. Creates nothing when there is no database (exit 1). |
| `setpassword <account>` | Sets an existing account's password to the contents of the file `HYPERDROP_PASSWORD_FILE` names, which it removes once read whatever the outcome, and signs out every device of that account. Never creates an account (exit 4 for an unknown one); a password the server refuses exits 5 with `password-too-short`, `password-too-long` or `password-common` on stderr. An administrator whose sign-in is off has it turned back on; an account that signs in with a company login alone exits 1 with `provider-bound` on stderr, and any other account whose sign-in is off exits 1 with `sign-in-off`. Run it with the service stopped. Prints `SETPASSWORD-DONE`. Shares are kept. |
| `company-login sign-out-all` | Ends every browser and app sign-in of every account that signs in with a company login, administrators included, and prints how many. Accounts, passwords and links stay. Run it before going back to a release older than 1.9, which cannot check who is still in your company: with the service stopped, right before installing the older binary, since while 1.9 still serves a person can sign in again after it. Creates nothing when there is no database. |
| `company-login unlock <code>` | Stores the company login unlock code, which lets this server set a company login up, turn it on and admit more people through it while it serves exactly the domain the code names. Surrounding spaces and line breaks are trimmed. Prints `holds a code for <domain>`. A text that is no unlock code exits 1 with `this code is not a HyperDrop unlock code`, and one HyperDrop did not sign with `this code was not signed by HyperDrop`; neither stores anything. Runs beside the running server, which reads the code at its next request. Creates nothing when there is no database (exit 1). |
| `company-login lock` | Removes the stored unlock code and prints `locked`. A company login that exists keeps signing people in and can be narrowed, turned off and deleted; it cannot be turned on or widened. Runs beside the running server. |
| `company-login status` | Prints `holds a code for <domain>`, the domain the stored code names (the server is unlocked only while it serves exactly that domain), or `locked`. |
| `reset2fa <account>` | Clears the account's second factor and recovery codes. Run it with the service stopped. Prints `RESET2FA-DONE` or `RESET2FA-ALREADY-OFF`; exit 4 for an unknown account. |
| `logs [--tail N]` | Prints the last N lines (default 2000, at most 5000) of the server's log across its rotated files. |
| `verify-update <binary> <signature>` | Exits 0 only when the signature is a trusted release key's, names this binary's bytes and this host's architecture, and is not older than the running version (see [`docs/security.md`](security.md#updates)). |

With no argument the binary starts the server; any other first argument exits 2 without touching the volume.

## The Linux install

The one-line installer (`platforms/linux/install.sh.in`, generated by
`platforms/linux/build-installer.sh`) downloads the release binary for the host's architecture
(amd64 or arm64), refuses it unless its SHA-256 matches the one baked into the installer, and runs
the embedded provisioner, `core/provision/provision.sh`, which is the same script the HyperDrop
apps upload over SSH. The provisioner is idempotent: running it again updates the binary and keeps
the data. It needs systemd and nothing else; nothing is compiled and no package manager is used.

It installs:

- the binary at `/usr/local/bin/hyperdrop-server` (`/usr/local/bin` so that under SELinux it is
  labelled `bin_t`; the previous binary is kept as `.old` until the new one answers health);
- the system user `hyperdrop` and the data directory `/var/lib/hyperdrop` (0700, owned by the
  account the service runs as);
- `/etc/hyperdrop/server.env` (0600): `HYPERDROP_DATA`, `HYPERDROP_ADMIN_PASSWORD_FILE`,
  `HYPERDROP_ADMIN_USER`, `HYPERDROP_AUTO_UPDATE`, `HYPERDROP_IP`, `HYPERDROP_DOMAIN`, `HYPERDROP_DDNS_NAME`,
  `HYPERDROP_BEHIND_NAT`, `HYPERDROP_ALLOW_PRIVATE`, `HYPERDROP_ACME_EMAIL`, `HYPERDROP_ACME_CA` and
  `HYPERDROP_UPDATE_DIR=/var/lib/hyperdrop/update`. It names the password seed file and never holds
  the password;
- `/etc/systemd/system/hyperdrop.service`, running as `hyperdrop` with
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` so it binds 80 and 443 without root, and sandboxed:
  `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `NoNewPrivileges`, `ProtectSystem=strict` with
  only the data directory writable, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, the kernel,
  control-group, clock and hostname protections, `UMask=0077`, `LockPersonality`,
  `MemoryDenyWriteExecute`, `RestrictRealtime`, `RestrictSUIDSGID`, `RestrictNamespaces`,
  `SystemCallArchitectures=native`, `SystemCallFilter=@system-service` (`EPERM` otherwise),
  `RestrictAddressFamilies` to IPv4, IPv6, Unix and netlink, `InaccessiblePaths` over the host's
  D-Bus, systemd, Docker, containerd and Podman control sockets, `Restart=always` and
  `GOMEMLIMIT` at 60% of the host's memory (at least 128 MiB), which the server lowers to fit free memory and never raises past that value, and `MemoryMax` at the host's memory less a tenth of it (96 MiB on a small host, at least 64 MiB over `GOMEMLIMIT`), past which the kernel ends the service and `Restart=always` brings it back. A container image may switch some
  of these off for every service with a drop-in of its own (the linuxcontainers images' `lxc`
  generator turns off `NoNewPrivileges`, `ProtectKernelTunables` and `ProtectControlGroups`, and
  more in a privileged container); the unit then runs with the rest, the bounding set,
  `RestrictSUIDSGID`, the system call filter and `InaccessiblePaths` among them. On a host whose capability bounding
  set lacks `CAP_NET_BIND_SERVICE` (some unprivileged containers) the unit asks for no ambient
  capability and the service still runs as `hyperdrop`, binding 80 and 443 only where the host's
  `ip_unprivileged_port_start` lets any account bind them;
- the root updater: `hyperdrop-update.path` watches `update/staged.bin` and starts
  `hyperdrop-update.service`, which runs `/usr/local/lib/hyperdrop/update.sh` as root (see
  [`docs/security.md` § Updates](security.md#updates)).

On a volume with no administrator the admin password is written to
`/var/lib/hyperdrop/admin-password.seed` (0600, by the service account), which the first boot
reads and removes. The provisioner refuses to run over a server that already has an administrator
unless `HYPERDROP_RESET_ADMIN=1` asks it to reset that administrator's password, which it does
by writing the same seed file and running `resetadmin` with `HYPERDROP_ADMIN_PASSWORD_FILE` naming
it (`HYPERDROP_RESET_DOMAIN=1` alongside also forgets the stored domain, so `HYPERDROP_DOMAIN` applies
again). A host with no swap gets a 512 MiB swap file at `/swapfile`, marked as HyperDrop's in
`/etc/fstab`, unless it has under 1.5 GiB of disk free, runs btrfs or refuses swap (a container).
`HYPERDROP_UNINSTALL=1` removes the service, the updater, the binary and that swap file;
`HYPERDROP_PURGE=1` with it also removes the data and the `hyperdrop` user. These and
`HYPERDROP_BIN_SHA256` (the expected SHA-256 of the uploaded `.gz`) are the provisioner's inputs;
the server itself does not read them.

Logs go to journald (`journalctl -u hyperdrop`) and to `logs/server.log` in the data directory.

## The Synology package

`platforms/synology/` builds one `.spk` per DSM generation (DSM 7, DSM 6.2) and CPU family. The
package runs the server as the package's own user, on the high ports the install wizard asked for
(`HYPERDROP_HTTP_ADDR=:5080` and `HYPERDROP_HTTPS_ADDR=:5443` unless changed), behind the router's
forwarded 80 and 443. Its start script sets `HYPERDROP_BEHIND_NAT=1`, `HYPERDROP_CHANNEL=synology`,
`HYPERDROP_PLATFORM=dsm7` or `dsm6`, and `HYPERDROP_LINKED_SCAN` to every mounted `/volumeN`, so the
shared folders the package user is granted (Control Panel, Shared Folder, Permissions) become the
roots a linked share may serve. The wizard's domain or free name, ports and optional
`HYPERDROP_TRUSTED_PROXIES` are kept in the package's `hyperdrop.conf`. Package Center updates the
package; the server's update route refuses on it.

## Running in a container

[docker.md](docker.md) is the guide to the published image, `ghcr.io/hyperdrophq/hyperdrop-server`.
It runs as the fixed user 10001 with no capability, keeps everything in `/data` and exposes ports 80
and 443; a server that finds `/data` not writable exits naming the fix. A container has no root
updater, so leave `HYPERDROP_UPDATE_DIR` unset and update by replacing the image.

`server/Dockerfile` builds a development image from the repository root
([building.md](building.md#run-it-locally)). A volume an older (root) image of it created needs
`docker run --rm -v <volume>:/data alpine chown -R 10001:10001 /data` once.
