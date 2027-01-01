# Security policy

## Reporting a vulnerability

Please report a vulnerability privately, never in a public issue, in either of two ways:

- through GitHub's private vulnerability reporting: the **Security** tab of
  [github.com/hyperdrophq/hyperdrop-server](https://github.com/hyperdrophq/hyperdrop-server), then
  **Report a vulnerability**
  ([direct link](https://github.com/hyperdrophq/hyperdrop-server/security/advisories/new));
- by email to **security@gethyperdrop.com**.

Include what an attacker needs (an account? a share link? nothing?), the request that shows it,
and what they gain. Reporters are credited in the release notes unless they prefer not to be
named.

## Supported versions

Only the newest release receives fixes. An official build on a Linux server installs each new
release on its own while its automatic updates are on ([Release check](docs/network-calls.md#release-check)), so a fix
reaches such a server within about a day of its release. A new server starts with them on unless
its install chose them off, and a server keeps the switch its volume stored, so one installed
with them off, or turned off later, stays off until an administrator turns them on. Such a
server, a Synology package (through Package Center) and a build of your own are updated by an
administrator, or by whoever built it, when the apps report a new release.

## Third-party code and security fixes

Before every release the libraries the server links are checked against the public vulnerability
databases (govulncheck over the Go modules, and the SQLite inside `modernc.org/sqlite` against
SQLite's own releases and CVEs). A release is not built over a finding.

A release that fixes a security bug, in the server's own code or in a library, says in its release
notes whether the bug could be reached in HyperDrop, and when it could, what an attacker needed and
what they gained. When that could not be established, the notes say so.

## How releases are trusted

Every official server binary carries an Ed25519 signature over its version, architecture and
SHA-256. A server installs an update only when the binary already installed verifies that
signature against the public keys in `server/internal/updatesig`, and it refuses a version older
than its own. From 1.20 a post-quantum ML-DSA-65 signature is published beside it: one that does not
verify is refused, a missing one is accepted for now
([`docs/security.md`](docs/security.md#updates)). The root-owned installer copies the staged file out of the service account's reach
before that check runs, so staging a file never equals running it.

Server Management installs an update of itself only when the archive's Ed25519 signature verifies
against the public keys in `core/serversig` (`ManagementKeys`), and a copy a package manager
installed never replaces itself. Each Windows and Linux release tagged here also publishes a signature of the
program inside every download, which is what a rebuild of the tagged source is compared with
([`docs/reproducible-builds.md`](docs/reproducible-builds.md#server-management)).

The web client a server serves at `/app` is a signed bundle as well, verified against the keys in
`core/webbundle` before it is installed. What each release key controls, how a key is rotated, and
what to do if one is stolen: [`docs/security.md` § The release keys](docs/security.md#the-release-keys).

The keys behind HyperDrop's other downloads are listed here as well, so that they can be checked
against a source other than gethyperdrop.com:

- the package signing key for the apt and dnf repository and every `.rpm`:
  `9D09 3499 BE6A DB30 C38F 3DAE 80AC 6826 B880 0F72`;
- the Android app's signing certificate, SHA-256:
  `5D:52:ED:33:33:73:13:67:09:37:AE:47:20:F7:EB:DD:17:B5:F8:BB:EC:44:2B:98:6B:E7:BE:BF:FA:B4:9C:C7`;
- the macOS apps' Developer ID team: `MG4RZ3LTJ2`.

## What the server defends

The full model, including what a leaked database or backup does and does not expose, is in
[`docs/security.md`](docs/security.md). In short:

- Uploaded bytes are served from a separate origin (`files.<domain>`), and uploaded documents
  render under a `Content-Security-Policy: sandbox` that allows scripts but never
  `allow-same-origin`, so an uploaded page cannot reach a viewer's cookies on the app's origin
  (`server/internal/api/origins.go`).
- A Receive Inbox's content is never served on a public route; only its owner reads it.
- A linked share serves only the folders the server was configured with and an admin granted,
  and every byte opens through `os.Root`, so a symlink cannot reach outside them.
- Every id and relative path is validated before it reaches a query or a path.
- Account tokens are 256-bit random values stored as SHA-256; passwords are bcrypt. Wrong
  sign-in and share passwords are rate limited per address; wrong second-factor codes, and the
  password re-entered to confirm a sensitive change, per address and per account.

## Deliberate trade-offs

Reviews of this repository, by people and by automated agents, regularly report the points below.
Each one is a choice the security model states, not an oversight, so it is not a vulnerability on
its own. A report that shows one of them doing more than is described here is a vulnerability, and
welcome.

| Reported as | What is so | Stated in |
|---|---|---|
| Device tokens never expire | Each is revoked on its own, by an administrator, or by a password change that signs the other devices out. Every device is listed with when it was last used. A token under 24 hours old cannot sign other devices out, and every new sign-in alerts the account's other devices. | [Passwords, tokens and secrets](docs/security.md#passwords-tokens-and-secrets) |
| A person who leaves the company keeps signing in through a company login | Google Workspace, Microsoft Entra ID, Okta, Keycloak, authentik, other OpenID Connect and SAML logins have no directory the server can ask, so it cannot learn that someone left. Instead every sign-in through such a login ends on a schedule: a browser after at most 7 days (24 hours unused), an app after 30 days, and a device it approved no later than that. A person removed at the provider keeps access until their sign-in ends or an administrator suspends or removes their account here; the provider refuses their next sign-in. A Slack login reads its workspace's members instead and signs out whoever has left it, and a Microsoft Entra ID, Okta, authentik, OpenID Connect or SAML login whose SCIM directory is active signs a person out in the request that deactivates them. | [Signing a browser in with a company login](docs/api.md#signing-a-browser-in-with-a-company-login), [SCIM provisioning](docs/api.md#scim-provisioning) |
| A SAML sign-in cannot start at the identity provider | The server takes a SAML answer only when it answers a sign-in this browser started at HyperDrop: its InResponseTo must name a live start, whose cookie the callback also requires. An answer posted unasked, from a provider's tile or test link, lands on the sign-in page. A sign-in begun at the provider has nothing to bind it to the browser it arrives in, so accepting one would let anyone holding an answer for their own account sign a visitor in to it. | [Signing a browser in with a company login](docs/api.md#signing-a-browser-in-with-a-company-login) |
| Whoever controls a SAML login's metadata address controls its sign-ins | A SAML login set up from a metadata address reads that address again every day and adopts the certificates and sign-in address it names, when it names the same entity id. The document's own signature is not checked: the trust is https to the address the administrator tested, as an OpenID Connect login trusts its issuer's discovery document. Whoever can change what that address serves can therefore sign people in, just as whoever controls the provider can. A failed read keeps the last good copy; a change is written to the server's log, naming the login and the new certificates' fingerprints, and to the audit log when it is on, and every administrator is told once (`loginTrustChanged`). Metadata pasted as a document is never read again. | [Setting up a company login](docs/api.md#setting-up-a-company-login) |
| The SAML ACS checks each posted answer as it arrives, before the browser's sign-in cookie is seen | The provider posts its answer cross-site, where the browser sends no sign-in cookie, so the ACS checks the answer for the start its state names (signature, the start's request, audience, destination, time) and keeps only the checked result under that start; the callback takes it with the start the cookie names, once, which is what binds it to that browser. A forged answer is refused at once and keeps nothing. Each post costs one signature check, and a start takes one: its first post claims it before the check, and any other post for it is refused without one. A forged proof counts a wrong guess on the lockout of the address that made the start, never the posting one, since any page can make a visitor's browser post a form there (10 in an hour block that address for 12 hours), and a refused start keeps its place among the 10 sign-ins in flight its address may hold until it expires (10 minutes), even when its callback runs during the check. So the starts of one address force at most 10 refused proofs before its block, and at most 10 refused checks of any kind every 10 minutes; a form is at most 256 KiB. A result (at most 1,280 bytes) is kept until the start is used or 60 seconds after its post at most; what is kept for one address's starts (each entry, a mark included, charged 256 bytes besides its result, and swept when its start expires) takes at most 1 MiB and all of it 16 MiB, past which the ACS sends the browser back to the sign-in page to try again. Only a post makes an entry: a start's callback takes its entry out and adds none, and a post for a start its callback has used is not checked, so starts made and sent to their callbacks with no post take none of that room. | [Signing a browser in with a company login](docs/api.md#signing-a-browser-in-with-a-company-login) |
| The SCIM token is a bearer secret that adds and removes people, and its lockout never refuses the right token | Whoever holds a login's SCIM token can make accounts and sign people out through it, as the company's identity provider does. It is 32 random bytes, shown once, kept as its SHA-256 alone and compared in constant time; a new token replaces it at once. A lockout per address counts wrong guesses (10 an hour lock the address for 12 hours) and never refuses the right token, because Okta and Entra send from addresses their other tenants share, and a lock on the right token would let any of those tenants stop the company's provisioning. The token's 256 bits are what keep a guesser out; the lockout keeps wrong-token noise down. | [SCIM provisioning](docs/api.md#scim-provisioning) |
| A provider that stops sending SCIM requests is not noticed | Nothing tells the server when provisioning stops (the job turned off or quarantined at the provider, the token revoked there), and no timer guesses from the silence, because silence most often means a stopped job while the people are still at the company. Until it resumes, a person deactivated at the provider stays signed in here. The login shows when its last SCIM request came, for an administrator to read. | [SCIM provisioning](docs/api.md#scim-provisioning) |
| SCIM deactivates any number of people at once | There is no mass-leaver guard for SCIM, unlike a Slack login's daily sync: each request is the provider's word about one person, sent because something changed there, and holding back part of a layoff would keep the people being removed signed in. | [SCIM provisioning](docs/api.md#scim-provisioning) |
| Matching pushed people by `userName` can tie a reused username to a new person | A login that matches people by their `userName` rather than an id the provider never reassigns could tie a username given to someone new to the old person's account. A person matched that way who is activated again after more than 30 days inactive is held as a conflict until an administrator decides it. | [SCIM provisioning](docs/api.md#scim-provisioning) |
| What a company's directory pushes is kept unencrypted | The pushed people's names, usernames, ids and email addresses sit in the server's database like the account rows beside them, until the provider deletes the person; the data directory is the boundary, as for files. | [What leaks when](docs/security.md#what-leaks-when) |
| Files are not encrypted at rest | The data directory is the boundary: whoever reads it reads every stored file. Encrypt the disk and every backup. | [What leaks when](docs/security.md#what-leaks-when) |
| The server can read share passwords back | A share's password is sealed under the volume secret so its owner sees it on every device, and it is checked against its bcrypt hash. The database alone does not open it, and whoever holds the volume secret can already read the files the password protects. | [Sealed values](docs/security.md#sealed-values) |
| There is no revocation for a stolen release key, and a forged high version blocks later updates | Both are stated, with what HyperDrop does and what an administrator can do. Reproducible builds give a check that does not depend on the key. | [The release keys](docs/security.md#the-release-keys) |
| The one-line installer checks a SHA-256, not the release signature | The installer and the binaries it fetches come from the same site, so a key pinned in that installer would add no independent check. The installer is the trust root of a new box; every later update must pass the installed binary's signature check. | [Updates](docs/security.md#updates) |
| A held share watch counts against its account, not its address | A signed-in app's share watch waits up to 50 s and does no work, and a company's apps share one office address, so while it is held it is not one of its address's 128 running requests and its connection leaves its address's 256. Watches are bounded instead by 16 per account and, over the server, by half the connections free memory pays for (at least 256). An account's 16 can therefore come from anywhere, and a server with many accounts holds many watches from one address; every one of them is a signed-in account, and a connection is counted against its address until its watch is admitted. A sharer's live-share poll is held the same way, two a share. Until it holds, a request to either route counts against its address under a second allowance of 128, apart from the address's other requests, so one address may have 256 requests under way, half of them to these two routes; both still count among the server's running requests, which free memory bounds. | [The load guard](docs/api.md#the-load-guard) |
| The load guard's request and connection limits only rise | Free memory falls under the server's own load, so each limit is the highest the server has read. When other programs take the memory, the separate low-memory line refuses new requests once 64 are running, and on a Linux install the systemd unit's `MemoryMax` ends the service before the machine runs out. | [The load guard](docs/api.md#the-load-guard), [configuration](docs/configuration.md) |
| A publicly posted live share can be kept busy by whoever controls enough addresses | A live share's transfer limits protect the sharer's computer and connection, and raise the cost of occupying a share: one address (an IPv4 address, an IPv6 /48) holds a tenth of the share's places, so a share takes at least ten networks to hold; a freed place goes to the waiting address that holds the fewest; and while anyone waits, a transfer that moves almost no data is ended, so every place held has to keep pulling data through the sharer's uplink. They do not make a public link impossible to occupy. A share password is the control for that: a visitor without it never reaches a transfer. | [Guessing and rate limits](docs/security.md#guessing-and-rate-limits), [What a visitor sees](docs/api.md#what-a-visitor-sees) |
| The route coverage tests read source code instead of the router | `http.ServeMux` cannot list what it holds, so the tests parse `server/internal/api` and fail on any route they cannot read: a `Handle` or `HandleFunc` call outside `api.go`, or a pattern that is not a string literal (`routesource_test.go`). The origin split, cookie routes, Receive Inbox containment and the second-factor allow-list all use that one list. | [Two origins](docs/security.md#two-origins) |
| A local run serves both origins from one host | That is the development mode, `HYPERDROP_ALLOW_PRIVATE=1` with no domain. A production server always splits them. | [Run it locally](docs/building.md#run-it-locally) |
| The container could be hardened further (`read_only`, `cap_drop`, `no-new-privileges`) | The image runs as uid 10001 with only `CAP_NET_BIND_SERVICE`; the rest belongs to how a container is run, and a Linux install's systemd unit applies it: `NoNewPrivileges`, `ProtectSystem=strict` with only the data directory writable, a system-call filter and more. | [configuration](docs/configuration.md) |
| The database is not checked at every start after a crash | The whole file is checked before the server answers when the machine itself went down (the kernel's boot id changed), when that cannot be told, and on the third stop in a row without a clean close. After a stop of the server process alone (a crash, a kill) the write-ahead log is replayed and nothing is checked: the kernel holds every byte the process wrote. A database file or stage list put back from a copy sits in another inode than the server recorded and is checked in full. Two cases are not caught at start: a disk that loses power or is unplugged while the machine stays up (the daily backup's check finds that damage within a day), and a database overwritten in place from a copy taken since the server last started, with the machine up since: delete `clean-close.json` after restoring a data directory by hand. | [The data directory](docs/configuration.md#the-data-directory) |
| The audit log can be edited by whoever runs the box | The audit log (on for a server installed with 1.11 or later unless its install chose off; otherwise off unless an administrator turns it on) is its own SQLite file, `audit.db`, with no hash chain: root on the server could rewrite a chain as easily as the rows. Taking the record off the box is the defence, and the export by cursor (JSON Lines ending with the last entry's number) makes that a script's job. Entries lost to a full queue, a full disk or a stopped server are written as gaps with their edges, never silence. | [What the audit log records](docs/api.md#what-the-audit-log-records) |
| The audit log does not record a share's owner, and names a signed-in colleague on a public link only by address | An owner's apps read their shares all day and the server cannot tell a sync from a download, so an owner's own reads are not entries. A public link is served on the files address, which takes no session, so whoever opens it is a visitor by address and browser, signed in elsewhere or not; a person is named when the share is shared with them or read through an app. | [What the audit log records](docs/api.md#what-the-audit-log-records) |
| One SQLite file and one machine | That is the design: one server per box, with every row in one file and the bytes as plain files beside it. | [Design in one paragraph](docs/building.md#design-in-one-paragraph) |

This repository's own checks run `go vet`, the whole test suite under the race detector,
`staticcheck` and `govulncheck`, and a commit is published here only after they pass. A `govulncheck` advisory listed
only "in packages you import" or "in modules you require" is one the analysis found no call to:
a later dependency update picks it up, and it is not handled as a vulnerability.
