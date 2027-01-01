# HyperDrop server HTTP API

This is the reference for the HTTP API of `hyperdrop-server`: what a client sends, what the
server answers, and what it refuses. It is written for someone building a client or auditing the
server. The server's configuration is in [`docs/configuration.md`](configuration.md) and its
security model in [`docs/security.md`](security.md).

The API has two halves. The **authenticated API** under `/api/` is what client apps use: every
call carries a bearer token minted by signing in. The **public routes** (`/share/…`, `/view/…`,
`/download/…`, `/receive/…` and the rest) are what a link's recipient opens in a browser: they
take no account, and the share's random id is the capability.

Every route the server registers is listed in [§ Route index](#route-index) at the end, and every
machine-readable error code in [§ Error codes](#error-codes).

## Contents

- [Conventions](#conventions)
- [Versions and the client header](#versions-and-the-client-header)
- [Authentication](#authentication)
- [Your account](#your-account)
- [Accounts (admin)](#accounts-admin)
- [Shares](#shares)
- [Uploads](#uploads)
- [Files and folders in a share](#files-and-folders-in-a-share)
- [Previews and gallery records](#previews-and-gallery-records)
- [Receive Inboxes](#receive-inboxes)
- [Linked shares](#linked-shares)
- [Live shares](#live-shares)
- [Server administration](#server-administration)
- [AI apps (MCP)](#ai-apps-mcp)
- [Push notifications](#push-notifications)
- [Public routes](#public-routes)
- [The load guard](#the-load-guard)
- [Error codes](#error-codes)
- [Route index](#route-index)

## Conventions

**Hosts.** A server serves one domain. Its pages, the password form and the API answer on
`<domain>`; uploaded bytes answer only on `files.<domain>`, a separate browser origin (see
[§ Two origins](#two-origins)). The `/api/` surface answers on any host the server is reached by,
including its bare IP address. A call carries its bearer token, so a page on another origin has
no more power over it than any other HTTP client. The one cookie `/api/` reads is the web
client's session, `__Host-hd_web`, and only on the app host, from the web client's own page
(`X-HyperDrop-Client` naming the web platform, a same-origin fetch), on the JSON routes
`server/internal/api/cookieroutes.go` lists; every other route refuses it, and no other cookie is
read.

**JSON.** Request and response bodies are JSON (`Content-Type: application/json`) unless a route
says otherwise. Times are RFC 3339 in UTC. A field marked *omitted when empty* is absent rather
than `false`, `0`, `""` or `[]`, and its absence means exactly that value.

**Strict request bodies.** Every JSON request body is decoded strictly: a field the route does not
know, or anything after the JSON value, is a `400` with the message `invalid JSON: this server does
not know the field "<name>"` (or `invalid JSON`). A body larger than the route's cap answers the
same `400 invalid JSON`. This is what makes a newer client's new field a loud refusal on an older
server instead of a silently dropped one; see [§ Versions](#versions-and-the-client-header).

**Errors.** A refusal is `{"error":"<sentence>"}`, plus `"code":"<code>"` when the condition is one
a client words or acts on specially. Branch on the status and the `code`, never on the sentence.
The codes are listed in [§ Error codes](#error-codes). A failure the server did not expect is a
`500` whose body is `{"error":"internal error (ref <8 hex>)"}`: the cause goes to the server's log
under that reference and never into the response, since it can name a table, a driver error or a
path on the data volume. A database that cannot answer is a `500` on every route, including sign-in
and token checks, never a `401`: a fault must not read as a revoked token or a wrong password.

**Response compression.** The authenticated `GET` routes that answer JSON lists (`GET /api/me`, the
share list and share reads, the change feed, the users list, token and source listings and the
rest of the routes marked *compressed* below) and the server's public pages (the share page, the
status poll, the Receive Inbox page, the front page and the not-found page) honour
`Accept-Encoding`: `zstd` when offered, else `gzip`, never a coding offered with `q=0`, and never
for a request carrying `Range`. A compressed response has `Vary: Accept-Encoding` and no
`Content-Length`. `/view` and `/site` negotiate for text files only (see
[§ Public routes](#public-routes)); `/download` and `/zip` are never content-encoded, so their
`Content-Length` is exact.

**Request bodies are judged by stalls, not by time.** The server sets no whole-request timeout,
since an upload legitimately runs for hours. Request headers must arrive within 10 seconds. A
request body may make the server wait at most 60 seconds in one read, and the waits summed over
the body may reach 2 minutes plus one second for every 1,024 bytes received; past either limit the
request fails, and an upload route answers `408 body-incomplete` (as it does a body whose
connection ended before it was whole). Time the server spends elsewhere (writing to disk, relaying to a slow visitor) is
not counted, so a body that keeps arriving at any usable rate never fails, and a cut upload resumes
like any dropped connection.

**Every response** carries `X-Content-Type-Options: nosniff`, the redirects between the two
origins and their refusals included.

**Ids and paths.** A share id is 16 base58 characters, or 10 on an older share. A file's public **slug** is a UUIDv4,
minted when the server first learns the file and kept for the life of the entry. A relative path
(*relpath*) names a file inside a share: `/`-separated, clean, relative, with no `.` or `..`
segment, no NUL or backslash, at most 4,096 bytes with segments of at most 255; anything else is a
`400`. Every relpath a request names is normalized to Unicode NFC on arrival, so the composed and
decomposed spellings of `café` are one path on every route. A path bytes are uploaded to (a single upload, a ranged chunk, a batch entry, staged or not) is also valid UTF-8, or it is a `400`: JSON cannot carry any other name, so no listing could name the file. A path that addresses the server's own disk (a linked share's
source) is the exception and is matched byte for byte.

## Versions and the client header

The server's version (`GET /api/health` → `version`, `MAJOR.MINOR.PATCH`) is the version of the
wire contract. A minor version adds routes and fields; a patch never changes the wire.

**The window.** A client `M.N` and a server `M.K` work together when `|N-K|` is at most the smaller
of their widths: 1 up to minor 5, 2 from minor 6. So a 1.7 client works with servers 1.6 to 1.9.
Inside the window:

- a server keeps every request and response of every client inside its window working;
- a new response field is *omitted when empty*, and its absence means "off";
- a client sends a new field, or calls a new route, only when the server's version says it has
  it. The server refuses an unknown field (see [§ Conventions](#conventions)), so a client that
  skipped that check gets a `400`, never a silently ignored field.

**`X-HyperDrop-Client: <version> <platform>`.** An authenticated request may name the client that
sends it, for example `X-HyperDrop-Client: 1.0.0 linux`: a version of 1-4, 1-5 and 1-6 digits and
a platform of 1 to 16 lowercase letters and digits. A value off that shape is ignored. The server
records it on the calling token (shown as `clientVersion`/`clientPlatform` in
`GET /api/me/tokens` and as `latestClient` on accounts) and judges it against its own window
before it reads the token:

- a client too old for this server → `409 client-outdated`;
- a client too new for this server → `409 server-outdated`.

The sentence names both versions and links the help page. A request with no header, or one off
the shape, is not judged. The routes that repair a mismatch are never judged:
`POST /api/server/update`, `GET /api/me`, `GET /api/me/totp`, `POST /api/me/totp` and
`POST /api/me/totp/confirm`. The unauthenticated routes (`GET /api/health`, sign-in, invites,
device links) are not judged either.

A client should also check the window itself, from `GET /api/health`, before it sends a
credential, and should refuse a server whose `serverID` differs from the one it saw first behind
the same address (see `GET /api/health` in [§ Server administration](#server-administration)).

## Authentication

Every account has one of two **roles**, `admin` or `user`. The first administrator is created on
first boot from `HYPERDROP_ADMIN_USER` and the admin password seed
([`docs/configuration.md`](configuration.md#environment-variables)); every other account is created
by an administrator. There is no account with special powers by its name.

**Tokens.** A client signs in once and keeps the **device token** it is given:
`hd_u_` followed by 64 hex characters (256 random bits). The server stores only its SHA-256, so the
token appears exactly once, in the response that minted it. Send it as
`Authorization: Bearer <token>` on every `/api/` call. Tokens do not expire; one is ended by
signing out, by revoking it from another device, by a password change that signs other devices
out, or by an administrator resetting the account's password or deleting it. An account holds at
most 200 tokens: minting one more removes the least recently used. A token's optional `label`
(at most 128 bytes) names the device in the account's token list.

An authenticated route answers:

- `401` `{"error":"invalid or missing token"}` (no code) for a missing, unknown or revoked token;
- `403 account-disabled` when the account is suspended or past its expiry;
- `403` `{"error":"admin only"}` (no code) on an admin route for a `user`;
- `409 client-outdated` / `server-outdated` as described above, before any of these.

**Usernames** are 3 to 32 characters of `a-z 0-9 . _ -` (`400 bad-name` otherwise). **A chosen
password** is 8 to 72 bytes (`400 password-too-short` / `password-too-long`). One of the 10,000 most common passwords is refused with `400 {"error":"this password is too common, choose another"}` (no `code`). The check applies only where a person chooses a password (creating an account, an administrator setting one, `PATCH /api/me/password`, the Synology rescue page, setting a share's password), never to a generated password, a sign-in, a password a visitor types to open a share or the first administrator's password at install. A password already
set is never measured. Passwords are stored as bcrypt hashes (cost 12). A generated password is 16
base58 characters.

### Signing in

| Call | Behaviour |
|---|---|
| `POST /api/auth/login` `{"username","password","label","totp"}` | No auth. → `200 {"token","user":<account>}`. `username` and `password` are required (`400` otherwise, no code). A wrong username and a wrong password answer the same `401 bad-credentials`, and an unknown username costs a bcrypt compare like a known one. A suspended or expired account → `403 account-disabled`, answered only after a correct password. An account with a confirmed second factor and no `totp` → `401 totp-required`; a wrong, replayed or unknown code → `401 totp-invalid`. `totp` takes an authenticator code or a recovery code. Lockouts, an account's lane and the busy answer: [§ Lockouts and rate limits](#lockouts-and-rate-limits). |
| `POST /api/auth/invite` `{"token","label"}` | No auth. Spends a one-time **invite** for a device token, answered exactly as login. An invite (`hd_i_` and 64 hex, stored as its SHA-256) is minted with every account an administrator creates and with every password an administrator sets, lives 7 days, and is cleared by any password change, by turning a second factor on and by turning a confirmed one off, and survives a sign-in with the password; an account holds one at a time. Unknown, spent or expired → `404 invite-invalid` (one answer for all three); an account with a confirmed second factor → `403 invite-needs-code`, and the invite is not spent; a suspended account → `403 account-disabled`. `token` missing → `400` (no code). |
| `DELETE /api/auth/token` | Signs the calling token out → `204` (also when it is already gone). Its push registration goes with it. So do, transitively, every computer it [signed in by phone](#signing-a-computer-in-with-a-phone) and every web session it approved, as at [`DELETE /api/me/tokens/{id}`](#your-account) for the caller itself; the phones it signed in through a device link stay signed in. |

### Web sessions

The web client never holds a device token. It signs in to a **web session**, carried only in the
cookie `__Host-hd_web` (`HttpOnly; Secure; SameSite=Strict; Path=/`, no `Domain`, so it never
reaches `files.<domain>`). A session's value is `hd_w_` followed by 64 hex characters; the server
stores a domain-separated hash of it (SHA-256 of `hyperdrop-web-session` and a newline before the
value), so it never works as a bearer token. A session is a row of the account's token list,
labelled `Web browser · <browser> on <system>`, revocable there and ended by a password change
like any device. A **public** session (the default) is a browser-session cookie that ends 30
minutes after its last use or 12 hours after sign-in, whichever comes first; a **kept** one
(`keep`, "this is my computer") lives 30 days after its last use, its cookie with
`Max-Age=2592000`. A request marked `X-HyperDrop-Background: 1` does not count as a use. A use
moves a session's deadlines at most once a minute; when it moves a kept one's, the answer sets the
cookie again with a fresh `Max-Age=2592000`. Every `Set-Cookie` of the session cookie, a clear
(`Max-Age=0`) included, carries all of `HttpOnly; Secure; SameSite=Strict; Path=/`: a browser
ignores a clear of a `__Host-` cookie without `Secure`.

**A limited session.** A session a company login with no directory signs in ([§ Signing a browser
in with a company login](#signing-a-browser-in-with-a-company-login)) ends at a time no use
moves: a kept one 24 hours after its last use or 7 days after its sign-in, whichever comes first,
its cookie's `Max-Age` running to that end and never sliding; a public one keeps the public
limits. A session a phone approves ends no later than that phone's sign-in when the phone's has
an end, and is limited then too. `GET /api/me/tokens` names a limited session's end as
`renewAt`. Every sign-in's answer (`"session"`) states the session as the server holds it:
`expiresAt` its end and `idleSeconds` its idle limit (86400 for a kept limited one).

A request **without** an `Authorization` header is judged by the cookie only when it arrived on the
app host (any host when the server has no domain), carries `X-HyperDrop-Client: <contract> web`,
its `Origin`, when present, is the app origin, and its `Sec-Fetch-Site`, when present, is
`same-origin`; otherwise it is `401` like a missing token. A request with an `Authorization` header
is judged by its bearer token alone.

A web session takes only the routes that answer JSON a browser may hold. A route that answers file
bytes or other non-JSON content on the app origin (`GET /api/sources/file`, the owner's poster and
tile reads, `GET /api/admin/log`, `GET /api/audit/export`), and a route that mints or answers a bearer token or exists for
installed apps alone (the device links, a phone's claim, approval and denial of a browser's
sign-in, push registration, console activity, `DELETE
/api/auth/token`, `POST /api/server/update`, `PUT /api/server/web`, the Live Share routes, `GET /api/local-addresses`),
answers a web session `401 web-session-refused` before the session is looked up, so the refusal
does not count as a use. Every answer to a web session carries `Cache-Control: no-store`. An admin
**write** (any method but `GET` and `HEAD` on an admin route) from a web session needs the session
elevated (`POST /api/web/session/elevate`, below): `403 web-elevation-required` otherwise, a code
of its own, distinct from a route's [step-up](#step-up) (`step-up-required`). A route that asks for
`currentPassword` still asks for it, and checks it, but on **admin routes** an elevated session is
not asked for the second-factor code (the elevation proved it within the last 10 minutes), so one
admin change from the web needs one code. An admin route aimed at the caller's own account
(`PATCH /api/users/{name}` with the caller's own name) and every other route's step-up (changing
your own password, turning your second factor off, new recovery codes) ask for the code from every
caller, elevated or not. The elevation itself always asks for the code. An admin read needs no
elevation, and a device token never does. A `DELETE /api/me/tokens/{id}` that signs the calling
web session out, its own row or the device that approved it, also clears its cookie. A password change made from a web session answers no
token: see `PATCH /api/me/password`. A web session's `PATCH /api/users/{name}` naming its own
account with `password` or `resetPassword` → `403 use-change-password`, and nothing changes: the
own password changes through `PATCH /api/me/password`. A bearer caller is not refused.

| Call | Behaviour |
|---|---|
| `POST /api/web/session` `{"username","password","totp","keep"}` | No auth; the request must meet the cookie's conditions above (`403 web-session-refused` otherwise). → `200 {"user":<account>,"session":{"keep","expiresAt","idleSeconds"}}` and the cookie, `Cache-Control: no-store`; never a token. Answers and lockouts are login's, including the account's lane, shared with login; a browser holding a valid `__Host-hd_known` cookie (set by a sign-in with `keep:true`, read by this route alone) is counted on a lane of its own instead: [§ Lockouts and rate limits](#lockouts-and-rate-limits). The web client turned off → `403 web-off`; not served ([§ The web client](#the-web-client)) → `503 web-unavailable`. |
| `GET /api/web/session` | Web session only (`400 web-session-only` for a bearer). → `200 {"user","session":{"keep","expiresAt","idleUntil","elevatedUntil","openedFromApp"}}`, `elevatedUntil` only while elevated, `openedFromApp: true` only for a session an app opened (a hand-off), which reads `GET /api/audit` without the elevation. No bundle served → `503 web-unavailable`. |
| `DELETE /api/web/session` | Web session only (`400 web-session-only` for a bearer); the request must meet the cookie's conditions above (`401` otherwise). Deletes the session the cookie names, if any, clears the cookie and clears every share access cookie (`hd_<share id>`) the request carries, with the attributes its unlock set (the page origin's copies). With a domain it answers `200` `{"accessClear":"https://files.<domain>/access/clear?t=<token>"}`, composed from the server's own origins, and sets the one-minute `hd_clear` cookie (`Domain=<domain>`, `Path=/access/clear`) holding the token's nonce; the web client loads exactly that address as a picture, which clears the files origin's copies. A file link's cookies (`hdf_<fileKey>`, `Path=/f/<fileKey>`) reach neither this route nor the clear's, so the sign-out ends them through the browser's unlocks cookie instead: every `hdf_<fileKey>` is signed over its value, and the clear that runs on the origin holding it (this route on a server with one origin, `GET /access/clear` on a split one) clears it, which leaves every file link of the browser asking for its password again. Without a domain, `204` and no `accessClear`. Either answer comes whatever the cookie names (a session signed out, expired or revoked, none at all) and whether or not the web client is served. Never judged against the version window. |
| `POST /api/web/session/elevate` `{"currentPassword","totp"}` | Web session only. A [step-up](#step-up) (`totp` on an account with a second factor) → `200 {"elevatedUntil"}`, 10 minutes from now. No bundle served → `503 web-unavailable`. |

### Signing in a phone from a signed-in device

A signed-in device can let a second device (typically a phone) sign in to the same account
without typing the password on it. The signed-in device mints a short-lived **device link** and
shows its secret (as a QR code, say); the phone claims it, shows a two-digit number, and the owner
types that number on the first device to approve.

| Call | Behaviour |
|---|---|
| `POST /api/me/device-links` `{"currentPassword"?,"totp"?}` | Mints a link for the calling token. No password is needed; the body may be `{}`. A body with `currentPassword` is checked as a [step-up](#step-up) and marks the link stepped up, so its approval takes the number alone. A token younger than 24 hours on an account without a second factor is refused `403 device-too-new` unless the body carries `currentPassword`; that refusal comes before any password is checked, so it counts no lockout. → `201 {"id","secret","expiresAt","windowEndsAt"}`. The `secret` (32 random bytes, base64url) is answered once; the server keeps its hash. A link lives **30 s** unclaimed; `windowEndsAt` is 3 minutes after the mint, the last moment it can be renewed. Minting removes every other live link of the account. |
| `GET /api/me/device-links/{id}` | *Compressed.* The link's state, for the token that minted it: `{"state","expiresAt","label","platform","sameNetwork","address"}`. `state` is `minted`, `claimed`, `approved`, `spent`, `burned` or `expired`. Once a phone claimed it, `label` and `platform` are what the phone sent, and `sameNetwork` is `true` when it claimed from the minting device's address (an IPv6 address compared by its /64), and `address` is the address the phone claimed from, answered while the link is claimed or approved and kept in memory only (absent after a restart); each is omitted when empty. Another token's link → `404 device-link-invalid`. |
| `POST /api/me/device-links/{id}/renew` | A minted, unclaimed link gets a new `secret` and a new 30 s, never past `windowEndsAt` → `200`, the mint's shape. The old secret stops working. Anything else → `404 device-link-invalid`. |
| `POST /api/me/device-links/{id}/approve` `{"number","totp"}` | Approves a claimed link with the number the phone shows → `204`. A `number` outside 10-99 → `400` (no code), the link unchanged. A different number → `409 device-link-wrong-number`, and the link is **burned**. Then, on an account with a second factor, a link not stepped up needs its code in `totp`: missing → `401 totp-required`, wrong → `401 totp-invalid`, the link left claimed; wrong codes count as step-up guesses. Not claimed, or past its claim window → `404 device-link-invalid`. |
| `POST /api/me/device-links/{id}/deny` | Burns a link that is not yet spent → `204`; otherwise `404 device-link-invalid`. |
| `POST /api/auth/device-link/claim` `{"secret","label"}` | No auth. The phone presents the scanned secret. The first claim of a live link wins and starts a 5-minute window to finish → `202 {"claimId","pollSecret","number","approver","username"}`: `number` (10-99) is what the phone shows, `approver` the label of the device that minted the link. The phone's platform is read from its `X-HyperDrop-Client`. A second claim of a link already claimed or approved **burns** it. Unknown, expired, burned, spent or malformed → `404 device-link-invalid`. |
| `POST /api/auth/device-link/poll` `{"claimId","pollSecret"}` | No auth. → `202 {}` while the claim waits for approval (not counted on any lockout), then `200 {"token","user"}`, exactly as login, once approved. The token is minted in the transaction that marks the link spent, so a link yields at most one token. Anything else → `404 device-link-invalid`; a suspended account → `403 account-disabled`. |

Every `device-link-invalid` from the two unauthenticated routes counts on the sign-in lockout. The
row keeps only hashes of the secrets and an HMAC (under the volume secret) of each device's
address. Link rows are removed a day after their mint.

### Signing a browser in with a phone

The other way round: a browser that has no account to mint from (a public computer) signs in to
a web session with a phone already signed in to the account, without typing the password. The
browser asks for a **sign-in request** and shows its code as a QR code; the phone claims it with
its device token, the browser then shows a two-digit number, and the phone's owner types that
number on the phone, which approves (with the account's code when it has a second factor). The
browser's next poll sets the session cookie. Requests live in memory only: a restart forgets
every one, and so does turning the web client off.

The code is `hdweb1.` followed by unpadded base64url of `{"s":<the server's address>,"i":<its
serverID>,"w":<the request's secret>}`. A phone checks `s` and `i` against the server it is
signed in to before it sends the secret anywhere.

| Call | Behaviour |
|---|---|
| `POST /api/web/phone-sign-in` `{}` | No auth; the request must meet the cookie's conditions ([§ Web sessions](#web-sessions); `403 web-session-refused` otherwise) and the address must not be locked out. → `201 {"id","pollSecret","code","expiresAt"}`, `Cache-Control: no-store`: `code` the hdweb1 code above, `expiresAt` 2 minutes from now, when an unclaimed request lapses and the browser asks for a new one. An address key (an IPv6 address by its /64) holds at most 3 live requests, an IPv6 /48 at most 32 across its /64s, and an IPv6 /32 at most 128 across its /48s: past any → `429 locked-out`, `Retry-After` naming when the oldest of those lapses. A server holding 4,096 → `503` (no code) with `Retry-After`. The web client turned off → `403 web-off`; not served → `503 web-unavailable`. |
| `POST /api/web/phone-sign-in/poll` `{"id","pollSecret"}` | No auth; the same conditions and refusals as the request. → `202 {"state":"waiting"}` until a phone claims it, `202 {"state":"claimed","number","username"}` (the number to show, 10-99, and the account whose phone claimed it, which only the holder of `pollSecret` reads) until it is approved, then `200 {"user","session":{"keep","expiresAt","idleSeconds"}}` and the cookie, exactly as `POST /api/web/session` answers a public session: never kept, never a token. The session is labelled `Web browser · <browser> on <system>` from the `User-Agent` the request was made with, and records the approving device as `viaToken`. The poll that collects it spends the request, so a request yields at most one session. Unknown, lapsed, burned, denied or spent, a wrong `pollSecret`, or an approving device signed out since → `410 web-sign-in-expired`. The account suspended or expired since the approval → `403 account-disabled`, and the request is spent; an account deleted since takes the approving device with it, so → `410`. An account bound to a company login gets its session only once the login's directory calls the person a member, asked at this poll: anyone else → `403 not-a-member`, no answer → `503 provider-unavailable`, the request spent either way (a login turned off, without verified credentials or with no directory asks nothing, and an administrator, who keeps a password, is never asked about). A poll is never counted on the lockout. |
| `POST /api/me/web-sign-ins/claim` `{"secret","currentPassword"?}` | A device token (a web session is refused `401 web-session-refused`). A token younger than 24 hours on an account without a second factor owes proof of its owner: without `currentPassword` it is refused `403 device-too-new`, before any password is checked, so the refusal counts no lockout. With `currentPassword` (contract 1.12; an older server answers the unknown field `400`) the password is checked alone, as a [step-up](#step-up) without a code: a wrong one is `401 wrong-password`, counted on the lockout the device-link mint's password counts on (`429 locked-out` once it is spent), and the request keeps waiting, so the same code can be claimed again. A `currentPassword` is checked whichever token sends it. On an account with a second factor no password is needed: the approval asks the code. The first claim of a waiting request draws its number and gives it 5 minutes from the claim to be approved and collected → `200 {"id","browser","address","sameNetwork"}`: `browser` the summary of the browser's `User-Agent` (`Chrome on Windows`), `address` the address it asked from, `sameNetwork` `true` when the phone claims from the browser's address key. A claim of a request already claimed **burns** it, and a claim burns every other request the account claimed, so an account approves one at a time. Unknown, lapsed or burned → `410 web-sign-in-expired`. |
| `POST /api/me/web-sign-ins/{id}/approve` `{"number","totp"}` | The token that claimed it. A `number` outside 10-99 → `400` (no code), the request unchanged. A different number → `409 device-link-wrong-number`, and the request is **burned**. Then an account with a second factor gives its code in `totp`: missing → `401 totp-required`, wrong → `401 totp-invalid`, the request left claimed; wrong codes count as step-up guesses. → `204`. Not claimed by this token, or past its 5 minutes → `410 web-sign-in-expired`. |
| `POST /api/me/web-sign-ins/{id}/deny` | The token that claimed it: burns the request → `204`; otherwise `410 web-sign-in-expired`. |

A device token a phone signed in ([below](#signing-a-computer-in-with-a-phone)) approves no
browser: its claim → `403 desktop-sign-in-refused`.

### Signing a browser in with a company login

HyperDrop offers Slack, Keycloak, authentik and any other OpenID Connect provider today, in closed
testing. The server also answers for Google Workspace, Microsoft Entra ID, Okta and SAML 2.0, but they
are not offered yet: the web client lists them as planned for a later version, with nothing to set up.

On a server with a company login set up (Slack, Google Workspace, Microsoft Entra ID, Okta, Keycloak, authentik or another OpenID Connect provider), the web client's sign-in page offers it
beside the password. The browser leaves for the provider's page and comes back to this server,
which signs it in to the account bound to the person, makes one, or asks one more question first.
A sign-in in flight is stored under a hash of a random state for 10 minutes; the browser holds the
state alone, in the cookie `__Host-hd_login` (`HttpOnly; Secure; SameSite=Lax; Path=/;
Max-Age=600`, no `Domain`). The two `/login/` pages answer on the app origin only, and every
address they send the browser to is under the web client, `/app/`.

**A login with no directory** (`google`, `microsoft`, `okta`, `keycloak`, `authentik` and `oidc`): its credentials read
no directory, so the provider's proof at the sign-in is the membership answer, recorded as a
member's. The callback exchanges the code with the start's PKCE verifier and checks the ID token:
its signature against the issuer's keys in an asymmetric algorithm the issuer's discovery document
advertises (RS256 when it names none), its issuer, audience, expiry and nonce; a proof that does
not hold is `login-mismatch`. The token then admits the person by kind: Google Workspace by an
`hd` claim naming one of the login's domains; Microsoft Entra ID by `tid` naming the login's
tenant and `acct` 0, a member of that directory rather than a guest (a token without `acct` is
`login-mismatch`), the person named by `oid` in place of `sub`; Okta by its issuer alone; OpenID
Connect and authentik by the issuer and, when the login names one, its required claim carrying
the required value (a string equal to it, or a list holding it, at the top level of the ID token);
Keycloak by its issuer and its required claim carrying the required value the same way, a claim
every Keycloak login names, since a realm lets every one of its users into every client (a
Keycloak login without one admits nobody). A person the provider proves and the login does not admit
is `no-access`, `reason=not-a-member`, counted as no guess. Nothing asks about anyone after that:
the membership recheck and the daily sync pass such a login by, the confirm of an app's sign-in
and the polls of a computer or a browser a phone approves ask nothing, and the routes that read or
write a directory answer `409 provider-not-ready` (`GET …/members`, `POST …/picks`, a pick's
message, `GET …/usergroups`, a group following a user group, an administrator's
`POST /api/users/{name}/identities`); no share message goes through it. Instead every sign-in it
vouches for ends on a schedule, an administrator's included: a browser kept signed in 24 hours
after its last use or 7 days after its sign-in, whichever comes first, a public browser by the
public limits, an app 30 days after its sign-in, and a computer, browser or phone such a sign-in
approves no later than its approver. Each end is `renewAt` in `GET /api/me/tokens` and the
login's `sessionLimit` states the three limits; past its end a sign-in answers `401` like a
signed-out one. A write that takes away an account's own password at such a login (a
connect, a demotion of a bound administrator while the login is on, turning the login on for the
accounts linked while it was off) gives every sign-in the account already holds an end counted
from that write, never later than the end the sign-in already has: an app 30 days after the write,
a browser 7 days after it and, kept signed in, 24 hours after it unless used (a public browser
keeps its own, shorter limits). An administrator keeps its password through a connect and the turn-on, so the
sign-ins it already holds keep no end.

**Slack member events** (`loginkind_slack.go`, `slackevents.go`). The Slack login and its one-use setup info expose
`slackEventsUrl`. Both credentials endpoints accept an optional `slackSigningSecret` alongside
the three Slack values. The live login and `pendingWorkspace` expose only `hasSlackSigningSecret`
when present. A delegated key takes effect on admin confirmation. Replacing details without a
key clears the previous one. Its presence alone says nothing about the subscription in Slack.

`POST /login/{id}/slack-events` on the app host accepts JSON up to 256 KiB. Slack's v0 HMAC
covers the exact body and timestamp (within five minutes). Invalid signatures return 401.
A signed `url_verification` returns the challenge even before enablement. An enabled login
accepts `event_callback` for `user_change` in a selected `team_id` (other teams get 403).
For a linked subject, persist the latest event ID and due time before replying 200. A repeated
current ID, unrelated event or unbound person needs no new work. The worker started by
`NewServer` and stopped by `Drain` consults Slack outside the request, retries failed reads,
and applies the membership rules below. A newer event or installation supersedes an in-flight
result. The audit source is `slack-event`. Scheduled checks remain enabled.

**The membership recheck.** Every 5 minutes, the first time 30 seconds after the server starts,
the server asks each company login that is on about up to 100 people signed in through it (holding
a device token or a live web session; an administrator only while holding one the company login
signed in) whose last answer is older than 4 hours. A person the directory no longer calls a member
(deactivated, a guest, an invite still unaccepted, another workspace) is signed out of every device
and browser, an administrator only of those the company login signed in (an administrator keeps a
password); an answer about someone with nothing left to end only records it. The account, its
shares and its links stay.
A directory that does not answer, answers too slowly or answers what cannot be read says nothing
about anyone: nobody is signed out, and the login's `unknownSince` records when it stopped
answering until it answers again; a day of that is pushed to every administrator
(`loginChecksFailing`). A person the directory does not find at all (what a bot token of another
workspace gets for everyone) is signed out only when the same pass found someone: when every
answer is "not found", up to 3 other people bound to the login who are not in this pass's batch,
signed in or not, are asked about, and if none of them is found either, nobody is signed out and
the pass counts as no answer. Nobody is signed out as not found, either, unless Slack names the
login's own workspace (or organisation) as where the bot token is installed: a token of another
workspace can find the people a shared channel shows it. The daily sync asks the same before it
reads a page. A pass cut short by the server stopping signs nobody out and records
none of its answers, though a member one of those questions found may already be recorded. With nobody
due while the login is marked as not answering, one person is asked about so the mark goes once
the directory answers. A
computer or a browser a phone approves for a bound account is asked about when it collects its
sign-in.

**The daily sync.** Once a day, in the server's slot (02:00 local time plus a minute below 180 the
server's id picks, so 02:00 to 04:59), each company login that is on reads its whole directory:
every `users.list` page of every ticked workspace, at most one call every 3 seconds, waiting out a
`Retry-After` of at most 120 seconds, 3 tries a page, within 50 minutes. Only a complete listing
judges anyone. A run that stopped part way changes nothing and is tried again an hour later, up to
the next day's slot; it records why: `provider-unreachable` or `rate-limited` (nothing to do; it
retries), `wrong-workspace` (the bot token is installed in another workspace than the login's:
replace the details), `timed-out` (the directory is too large to read in 50 minutes; the recheck alone signs
people out meanwhile) or `stopped` (the server stopped). With a complete listing, each bound
person is what the listing says (a member in any ticked workspace is a member; someone no ticked
workspace lists is not one). Nothing is written when a ticked workspace, or the whole listing,
holds no member (`no-members-listed`: fix the workspace's install or untick it). The mass-leaver
guard protects sign-ins and is judged among the people who hold a device or browser a non-member
answer would end and are last known as members: when they are at least 10 and the listing calls
more than half of them non-members, the ones it calls non-members are left alone, every other
answer is still recorded and the run records `too-many-leavers` (check the workspace and who
left; those people stay signed in until a later run finds fewer of them or the recheck asks about
each). People signed in nowhere are always recorded, since that ends nothing. With fewer than 10
signed-in people last known as members only the no-member guard applies. Otherwise
everyone who is no longer a member is signed out as the recheck signs them out, whether or not
they are signed in anywhere the recheck would ask about; hand-picked people who left are marked,
and those back are cleared; then the groups that follow one of the login's user groups are
synced ([§ Groups that follow a user group](#groups-that-follow-a-user-group)), which a run that
stopped part way or that a guard stopped does not do. A storage error or a crash records `failed` (the server's log says
why; it retries in an hour). The recheck goes on judging people one by one whatever the sync
answers. The login's `dailyCheck` and `syncs` show the runs.

**An address change.** A login keeps the redirect address its credentials were verified with
(`verifiedRedirectURL`). While the server's own redirect address differs, whatever moved the
domain, the login owes its provider the new one (`needsRedirect`): it is left out of
`login-options` (and of health's `loginProviders`), and its start and callback answer `provider-not-ready`, all but an
administrator's own connect, which is the test of the new address. Once that connect has bound,
`PATCH /api/login-providers/{id}` `{"redirectDone":true}` records the new address and the login
shows again. Every administrator is pushed the new address once (`loginNeedsAddress`). Credentials
saved with no address recorded owe nothing until they are saved again.

| Call | Behaviour |
|---|---|
| `GET /api/web/login-options` | No auth; the web client served (`403 web-off`, `503 web-unavailable`). → `200 {"providers":[{"id","kind","name","label"}]}`, `Cache-Control: no-store`: each company login that is on, holds verified credentials, owes its provider no new redirect address, and that the provider can send the browser back for (the server serves a domain and the web client). `name` is the kind's own name (`Slack`, `Google Workspace`, `Microsoft Entra ID`, `Okta`; a Keycloak, authentik or OpenID Connect login's is its label), `label` the login's label: a Slack login's workspace, and for the other kinds the label its credentials were saved with (by default a Google Workspace login's first domain and an Okta login's issuer host). An empty list when there is none. |
| `GET /login/{id}/start` `?keep=0\|1&purpose=sign-in` or `?device=<request>` | A top-level navigation. Stores the sign-in, sets `__Host-hd_login` and answers `302` to the provider's authorize page with the state, a nonce and the callback address `https://<domain>/login/{id}/callback`; a Slack start carries no PKCE, and a start of any other kind an S256 PKCE challenge (and for Google Workspace `hd`, the login's domain, or `*` when it has several). `keep=1` asks for a kept session. Sign-ins in flight are capped as the phone sign-in's requests are: an address key (an IPv6 address by its /64) holds at most 10 live ones, an IPv6 /48 at most 32 and an IPv6 /32 at most 128, past any → `303` to `/app/sign-in?login=locked-out` (a callback frees its place at once); the server stores at most 4,096, past that → `503` (no code) with `Retry-After: 10`, and every start, and every housekeeping pass, deletes the expired ones. A login that cannot take a sign-in now (off, unverified, owing a redirect address, no domain, the web client not served) → `303` to `/app/sign-in?login=provider-not-ready`; a `purpose` other than `sign-in` → `?login=login-mismatch`. The caps are judged before the provider is built, so a start past one fetches nothing from the provider. A provider that cannot be built, whatever the cause (the issuer does not answer, or its discovery document reports another issuer, does not parse or leaves out an endpoint; the cause is logged once per build, not per start) → `303` to `/app/sign-in?login=provider-unavailable`; one build of a login runs at a time, a start arriving meanwhile waiting for it, and a failed build answers every start of that login for 10 seconds without asking the issuer again (an edit of the login, its deletion, and a test that makes new details its own forget the failure). With `device=<request>` it is the address an app opened the browser at ([§ Signing an app in with a company login](#signing-an-app-in-with-a-company-login)): the start is of purpose `device` for that request, which must be an app's request waiting for this login, checked before anything is stored (an unknown, answered, lapsed or cancelled one, or another login's → `303` to `/app/sign-in?login=login-expired`), and `keep` is ignored. |
| `GET /login/{id}/callback` | Where the provider sends the browser back, for a sign-in, an app's sign-in, a connect and a test (`POST /api/login-providers/{id}/test`) ([below](#connecting-an-account-to-a-company-login)). Every answer is a `303` into the web client, and every one but a parked sign-in drops `__Host-hd_login`: signed in → `/app/`, with the session cookie set as `POST /api/web/session` sets it (and `__Host-hd_known` on a kept one); parked → `/app/sign-in?step=choose`, `/app/sign-in?step=code` or `/app/sign-in?step=device`; refused → `/app/sign-in?login=<code>`, with `&reason=<reason>` for `no-access`; cancelled at the provider → `?login=cancelled`; a fault of this server → `?login=error`. In order: an address its callback lockout holds back → `login-expired`, the provider never asked; a `Sec-Fetch-Site` of `same-origin`, a request this server's own pages make → `login-mismatch` (absent, `cross-site`, `same-site` and `none` go on: `none` is a start the browser itself opened, from a bookmark, a typed address or a URL an app handed it, which keeps `none` across the provider's redirects; what refuses a forced or injected callback is its `state`, which must be the start the host-only `__Host-hd_login` cookie names); no cookie, or a sign-in that is unknown, expired or already used → `login-expired`; a query `state` other than the cookie's, another login's route, or a start that is not a sign-in, an app's sign-in, a connect or a test → `login-mismatch`, the sign-in spent. A login that cannot take a sign-in now → `provider-not-ready`, and while it owes its provider a new redirect address only an administrator's connect goes on. Then the provider: a cancel → `cancelled`; a proof that does not hold (state, code, signature, issuer, audience, expiry, nonce, workspace) → `login-mismatch`; no answer → `provider-unavailable`. The email and the display name the provider gives for the person, for every kind, are kept only when each is at most 256 bytes of UTF-8 with no control character, and are left empty otherwise. Then its directory: no answer → `provider-unavailable`; a guest, deactivated, invited or other-workspace person → `not-a-member`, with nothing recorded and nothing signed out; a login with no directory asks none (A login with no directory, above). A member's answer is recorded for the person (`lastCheck` `member`), with the binding when this sign-in binds them, so the confirm of an app's sign-in does not ask again within 60 seconds and a daily sync reading the directory at the same time leaves the person alone. Then a person bound to an account signs in to it: suspended or expired → `no-access`, `reason=suspended`; sign-in off → `reason=signed-off`; an account with a second factor parks at `code` and gets no session yet. A person an admin picked gets a `user` account with the pick's quota and is signed in. With auto-create on, the sign-in parks at `choose`, nothing created yet. Anyone else → `no-access`, `reason=not-picked`. An app's sign-in takes the same steps and never gets a session or `__Host-hd_known`; an administrator's account on a typed-code request is refused `no-access`, `reason=admin-needs-password`, before a second factor is asked, so no code is spent, the request left waiting; where a sign-in would be signed in (a bound member without a second factor, below the account's sign-in meter; a picked person, whose account is made without a session) it parks at `device` for the account → `/app/sign-in?step=device`, the cookie kept. A `reason` is named only once the provider has confirmed who the person is. Only the guesses count: `login-expired` (no cookie, or a sign-in unknown or expired) and `login-mismatch` (another state, another login's route, another purpose, a `same-origin` request, a proof that does not hold), each as a wrong guess on the address's **callback lockout**, a key of its own beside the address's password sign-in key with the same limit and block (10 wrong in an hour block it for 12 hours). Nothing after the provider confirmed the person counts (`not-a-member`, `no-access`, `identity-taken`, a parked sign-in), nor `provider-unavailable`, `provider-not-ready`, a cancel, `locked-out` or a fault of this server. A blocked callback lockout refuses company sign-in from that address and never its password sign-in. A connect lands on the account page instead once its start is found: bound → `/app/account?connected=<login id>`; refused → `/app/account?login=<code>` (with `&reason=` for `no-access`); cancelled → `?login=cancelled`. A login that answers by HTTP-POST (`saml`) takes the result its ACS checked, never this query, and its proof is judged there, where a proof that does not hold counts on the callback lockout of the address that made the start (§ SAML). |
| `POST /api/web/login/choose` `{"create":bool}` | No auth; the cookie's conditions ([§ Web sessions](#web-sessions); `403 web-session-refused` otherwise), the web client served, and `__Host-hd_login` naming a sign-in parked at `choose`, one use (`410 login-expired` otherwise). `create:true` makes a `user` account with the login's default quota, named from the person's name or email, bound to them, and answers as `POST /api/web/session` does; a login no longer making accounts → `403 no-access` (`"reason":"not-picked"`). `create:false` parks the sign-in at `connect` for the rest of its 10 minutes → `200 {"continue":"password"}`; the password sign-in that follows connects it. The login turned off meanwhile → `409 provider-not-ready`. For an app's sign-in `create:false` answers `200 {"continue":"password","next":"device"}`, the same park, so the page knows the sign-in ends on the confirm page (a browser's sign-in carries no `next`), and `create:true` makes the account without a session and parks the sign-in at `device` for it → `200 {"next":"device"}`, the cookie kept. |
| `POST /api/web/login/code` `{"totp"}` | No auth; the same conditions, and `__Host-hd_login` naming a sign-in parked at `code` (`410 login-expired` otherwise). The account must still be bound to the person (`403 no-access`), active (`"reason":"suspended"`) and not signed off (`"reason":"signed-off"`); a refusal here ends the sign-in. Then the code, or a recovery code, is checked as `POST /api/web/session` checks it, on the same lockout keys and with the same answers (`401 totp-required`, uncounted; `401 totp-invalid`; `429 locked-out`), and the login turned off meanwhile → `409 provider-not-ready`. The right code spends the sign-in before the session is minted, so a second right code → `410 login-expired`. → `200` as `POST /api/web/session` answers. For an app's sign-in the right code mints nothing: it is checked and the sign-in moved on to `device` in one write (a code it refuses stays unspent), the app's request records that the account passed its second factor, and the answer is `200 {"next":"device"}`, the cookie kept. |

### Connecting an account to a company login

An account that already exists binds its company identity here. A non-administrator bound to a login has no password
any more and signs in through the login; an administrator keeps the password and second factor.
Binding keeps the account's device tokens and web sessions. A binding is refused for an account
that is suspended, expired or signed off when it is written (`403 no-access` with the reason). A connect binds only the account its
start names, or the caller of a parked connect: the browser coming back from the provider is not
signed in on that navigation, so the stored start says who is connecting. Connecting the person
the account is already bound to changes nothing and answers success.

| Call | Behaviour |
|---|---|
| `POST /api/me/identities/{provider}/connect` `{"dropPassword":bool,"parked":bool,"currentPassword","totp"}` | A web session (`400 web-session-only` for a device token). A non-administrator must send `dropPassword:true`, the confirmation that the password stops working (`400 invalid` otherwise); an administrator keeps the password either way. Without `parked`, a connect replaces the password, so it asks what changing the password asks: an account with no password to give → `409 provider-bound`; no `currentPassword` → `403 step-up-required`; the login must take a sign-in now (`409 provider-not-ready`; an unknown login → `404 not-found`; an administrator's connect also goes on while the login owes its provider a new redirect address, the test of that address); then its place among the sign-ins in flight, taken before the provider is asked (`429 locked-out` or `503`, as `GET /login/{id}/start` counts them), and the provider (`503 provider-unavailable`); then the current password, and the code when the account has a second factor, checked and counted as `PATCH /api/me/password` checks them (`401 wrong-password`, `401 totp-required`, `401 totp-invalid`, `429 locked-out`). Only then is a start of purpose `connect` stored, naming the caller's account; the answer sets `__Host-hd_login` and is `200 {"url":"<the provider's page>"}`; the browser goes there, and the callback binds the person and lands on `/app/account?connected=<login id>`. The account suspended, expired or signed off by then → `no-access` with its reason; the person not a member → `not-a-member`; the person bound to another account, or the account to another person at the login → `identity-taken`. With `parked:true`: binds the person a sign-in parked at `connect` (the `{"create":false}` answer above) under the request's `__Host-hd_login`, with no second trip to the provider and no password asked again: the parked sign-in is spent first (none, unknown, expired or already used → `410 login-expired`), must be this route's login (`400 login-mismatch`), the calling web session must come from a password sign-in (`POST /api/web/session`) made at or after the second the sign-in was parked, as the one that follows the `{"create":false}` answer is (a session a phone approved, a company login's, or an older one → `410 login-expired`), and the login must still be on (`409 provider-not-ready`); then the same refusals as the callback's. → `204`, and every answer from the spent sign-in on drops the cookie. An app's sign-in is parked again at `device` for the caller once bound → `200 {"next":"device"}`, the cookie kept; the caller's password sign-in passed the account's second factor when it has one, which is recorded on the app's request. A non-administrator who owes a second factor under "require two-factor for every account" may call it; an administrator who owes one is refused `403 two-factor-setup-required`. |
| `DELETE /api/me/identities/{provider}` | Admin (a web session elevated). Removes the caller's own identity at the login → `204`; the caller keeps the password, and the sign-ins the login made end, the calling session among them when the login made it. Not bound there → `404 not-found`. A non-administrator is unlinked by an administrator. |
| `POST /api/users/{name}/identities` `{"provider","subject","currentPassword","totp"}` | Admin (a web session elevated), with the caller's step-up. Binds the account to the person `subject` at the login. In order: `provider` and `subject` (at most 256 bytes) → `400 invalid`; no such account → `404 user-not-found`; an account suspended, expired or signed off → `403 no-access` with the reason; the login without verified credentials, or with no directory to read the person from (any kind but Slack) → `409 provider-not-ready` (unknown → `404 not-found`; a login that is off links, so an administrator matches accounts before turning it on); the person bound to another account → `409 identity-taken`; no `currentPassword` → `403 step-up-required`; the login's directory must call the person a member now (`403 not-a-member`; no answer → `503 provider-unavailable`); then the step-up is checked, so a refusal the request would get anyway spends no code. The binding stores the person's name and email as the directory answers them, and the person is no longer a pick. A non-administrator's password gives way when the login is on; linked while the login is off, the account keeps its password until the login is turned on. An administrator's stays. The account bound to another person at the login → `409 identity-taken`. → `204`. |
| `DELETE /api/users/{name}/identities/{provider}` | Admin (a web session elevated). Removes the account's identity at the login → `204`; no such account → `404 user-not-found`, not bound there → `404 not-found`. What the login signed in is signed out in the same write: every token and web session of an account with no password of its own, and of an account with a password (an administrator's) only the sign-ins the login made. An administrator keeps the password, and a non-administrator has no way to sign in until an administrator sets a password or sends an invite. |

### Setting up a company login

An administrator sets a company login (Slack, Google Workspace, Microsoft Entra ID, Okta, Keycloak, authentik or another OpenID Connect provider) up: creates it, gives it the
credentials of the provider's app (typed, or pasted by someone else through a one-use link and then
confirmed), ticks an organisation's workspaces, decides who signs in, and turns it on. Every `/api/login-providers`
route is an administrator's; a write from a web session needs the session elevated
(`403 web-elevation-required`). The routes marked *step-up* also take the caller's
`currentPassword` (and `totp` when the account has a second factor; an elevated web session is asked
the password alone), checked after every refusal the request would get anyway, so a refusal spends
no code. No answer ever carries a secret, a token or a paste link other than the one just made. The
setup needs the server's domain and its web client: without either, the setup routes answer
`409 provider-not-ready` with `"reason":"domain"` or `"reason":"web"`, and a login's record answers
`notReady` with the same word instead of its addresses. Every call to the provider is bounded; a
provider that does not answer is `503 provider-unavailable` and nothing is stored.

**The kinds.** `"kind"` is `slack`, `google` (Google Workspace), `microsoft` (Microsoft Entra ID),
`okta`, `keycloak` (a Keycloak realm), `authentik` (an authentik application) or `oidc` (any other
OpenID Connect provider). Not every kind is offered to set up yet ([§ Signing a browser in with a
company login](#signing-a-browser-in-with-a-company-login)).
A `keycloak`, `authentik` or `oidc` login is named by its label: its
kind's `name` is `""`. A Slack login's credentials read its
directory as well as signing people in: typed or confirmed, they are the login's at once, its
directory is active once they are verified, and it follows user groups, sends messages and takes
picks. The other six kinds read no directory with their credentials. Their credentials, typed
(`POST …/credentials`) or pasted (`POST /api/web/login-setup/{token}`), wait in the login's
pending slot (`hasPending`, `pending`) until the administrator's own test sign-in through them
(`POST …/test`) makes them the login's, verified; meanwhile the live credentials, their
verification and on or off are unchanged. Such a login has no member list, picks, messages or user
groups, and its sign-ins end on a schedule ([§ Signing a browser in with a company login](#signing-a-browser-in-with-a-company-login)).

**A company login is started and widened only on an unlocked server.** A server is unlocked while
it holds an unlock code, signed by HyperDrop for exactly the domain it serves (compared lowercase;
a parent's or a child's code unlocks nothing; the code has no expiry). Whoever runs the server
stores the code with `hyperdrop-server company-login unlock <code>` and removes it with
`company-login lock` ([configuration](configuration.md)); no route takes one. The server reads the
code at each request, so a removed code, a new one and a changed domain show at once.
`GET /api/login-providers` answers `"locked":true` beside `"providers"` on a locked server and
leaves the field out on an unlocked one. On a locked server these calls answer
`409 provider-not-ready` with `"reason":"code"` (`"reason":"domain"` when the server serves no
domain) and the sentence "Company sign-in is by invitation: this server has no unlock code.",
once the body is known to be well formed and before any step-up is asked:

- `POST /api/login-providers`, `POST /api/login-providers/{id}/credentials` (every
  body), `POST /api/login-providers/{id}/test`, `POST /api/login-providers/{id}/setup-link` and
  `POST /api/login-providers/{id}/picks`;
- `PATCH /api/login-providers/{id}` when it turns the login on (`"enabled":true` on a login that is
  off) or turns `autoCreate` on;
- `POST /api/web/login-setup/{token}`, for a link that is valid (its `GET` answers what an unknown
  link does, and neither spends the link);
- `POST /api/users/{name}/identities`, and `POST /api/me/identities/{provider}/connect` (plain or
  parked) unless the account is already bound at that login;
- `POST /api/login-providers/{id}/scim-token`, minting a SCIM token, and
  `POST /api/login-providers/{id}/directory` with `"active":true`, activating a pushed directory;
- `PATCH /api/groups/{id}` with a `follows` naming a user group the group does not follow already.

**A login that exists keeps working on a locked server.** Nothing else is gated: its sign-ins and
the apps' sign-ins through it, the share messages, sending a picked person the link again, the
membership recheck, the daily sync, `POST /api/groups/{id}/sync`, every `GET`, every `DELETE`,
`"follows":null`, and a `PATCH` that turns the login or `autoCreate` off or sets the quota,
`matchDone`, `defaultGroups`, `directoryMatchDone` or `redirectDone`. Nor is the rest of SCIM: the endpoint (an `active` directory keeps adding, ending and regrouping people), revoking the token, deactivating the directory
(`"active":false`), the people list and resolving a conflict
(`POST /api/login-providers/{id}/scim-people/{scimId}/resolve`).

| Call | Behaviour |
|---|---|
| `GET /api/login-providers` | → `200 {"providers":[<login>]}`, with `"locked":true` beside it on a locked server (above). A login is `{"id","kind","name","label","issuer","clientId","enterpriseId","autoCreate","enabled","defaultQuotaBytes","createdAt","verifiedAt","hasCredentials","hasPending","needsRedirect","unknownSince","tenants":[{"id","label"}],"verifiedRedirectURL","matchDone","accounts","linkedWithPassword","redirectURL","manifest","createAppURL","notReady","pendingWorkspace","dailyCheck","syncs","capabilities","directory","sessionLimit","domains","tenantId","requiredClaim","requiredValue","startUrl","pending","scimMatch","samlProvider"}`: every stored field but the secrets; `accounts` counts the accounts that sign in with the login alone (the ones turning it off signs out), and `linkedWithPassword` the linked accounts, not administrators', that still hold a password of their own (linked while the login was off; turning it on takes it); `redirectURL` is the callback address `https://<domain>/login/{id}/callback`, `manifest` the Slack app manifest (YAML) naming it and `createAppURL` `https://api.slack.com/apps?new_app=1&manifest_yaml=<the manifest>`, the three present while the server can host the login. `needsRedirect` is that redirect address while the login's credentials were verified with another one (`verifiedRedirectURL`), and `""` otherwise; `unknownSince` is when the login's directory stopped answering the membership recheck, `null` while it answers. `capabilities` (`{"groups","messages","picks","scim"}`) is what the login's kind does besides signing people in: a Slack login follows user groups, sends messages and takes picks, the other kinds do none of the three, and Microsoft Entra ID, Okta, authentik and OpenID Connect take SCIM (a directory the company pushes to the server; Keycloak takes none). `directory` (`{"kind","state"}`): `kind` names the kind of directory the login's type takes, `pull` for Slack and Google Workspace (a directory the server reads) and `push` for Microsoft Entra ID, Okta, Keycloak, authentik and OpenID Connect (one a company's directory writes to the server); `state` is `active` for a Slack login with verified credentials; for any other login it is the directory's stored state: `none`, `connecting` (set up and filling) or `active` (the authority on who is a member). `POST /api/login-providers/{id}/directory` takes a Google Workspace login's back to `none`, and revoking the SCIM token (`DELETE /api/login-providers/{id}/scim-token`) a pushed one's. A login whose kind takes SCIM is `connecting` from its first SCIM token and `active` only while it holds one and an administrator activated it. While it holds a token its `directory` also answers `url` (the SCIM endpoint's address, absent while the server serves no domain), `tokenAt` (when the token was minted), `lastRequestAt` (the last request the token came with, written at most once a minute, absent before the first) and what activating would do now: `counts` (`{"pushed","usable","matched","toMake","conflicts","signOut"}`: the people pushed, those with a usable id, those of them tied to an account, the accounts activating makes, the people in conflict, and the accounts it signs out) and `signOutNames` (at most 100 of the accounts it signs out, by display name, else account name, sorted; absent when it signs out nobody), and `matchDone` (`true` once an administrator passed the directory's match step with `directoryMatchDone`, absent while it is owed; cleared whenever the directory goes to or from `none`, and by a person pushed whom activating would make an account for while an account the step lists remains, § SCIM provisioning, Activating); every one of these is absent on any other login. `scimMatch` is the pushed attribute a login whose kind takes SCIM ties its people to sign-ins by (`externalId`, or `userName` on a kind that ties people by it), absent on every other login. `samlProvider` is the provider a `saml` login is set up with, as an administrator chose it (`okta`, `entra`, `google` or `other`; § SAML, The provider), absent when none was chosen and on every other login. `sessionLimit` (`{"web","webIdle","apps"}`, in seconds: 604800, 86400 and 2592000) is present on a login whose sign-ins end on a schedule: one whose directory is not `active`, never a Slack login. A directory becoming `active` takes the scheduled ends off the sign-ins the login made that have not ended; leaving `active` gives them ends counted from then. `domains` (Google Workspace), `tenantId` (Microsoft Entra ID) and `requiredClaim` with `requiredValue` (OpenID Connect, Keycloak and authentik) are the kind's own settings of the live credentials, each absent when empty. `startUrl` is `https://<domain>/login/{id}/start`, where a browser starts a sign-in (the address an identity provider's own launcher opens, its initiate login URI), present while the server can host the login. `pending` (`{"id","issuer","clientId","label","domains"?,"tenantId"?,"requiredClaim"?,"requiredValue"?,"pasted"?}`, never the secret; `id` names the save that stored it, a digest that changes with every save, even of the same values, and tells nothing of what is sealed) is what waits in the pending slot of a login of the other six kinds, absent when nothing waits, with the kind's own settings named as the live ones are (`requiredClaim` and `requiredValue` for OpenID Connect, Keycloak and authentik, absent when the waiting details carry no claim, so an administrator sees before testing whether pasted details limit who is let in); `pasted` is `true` when the details came through a paste link, whose holder chose the provider's address, and is left out when the administrator saved them, whichever came last deciding. `pendingWorkspace` (`{"id","name","enterpriseId","enterpriseName"}`, the last two only for an organisation's workspace; `id` empty for an install across a whole organisation) is the workspace pasted credentials were verified to reach, present while they wait for the administrator, so the administrator sees whose app they are before confirming them. `dailyCheck` (`{"at","complete","members","signedOut","picksLeft","error"}`) is the newest finished run of the [daily sync](#signing-a-browser-in-with-a-company-login): when it finished, whether it read the whole directory, the members it read (for a complete run each person listed as a member once, Slack's own bot left out; for an incomplete run the sum of each workspace's members on the pages read before it stopped, so a person in two workspaces counts twice and Slack's bot is in it), the people that run signed out (sign-ins it ended), the picked people this listing found gone (a standing count, unlike `signedOut`; 0 when the run wrote nothing), and its error (`""` for none; `provider-unreachable`, `rate-limited`, `timed-out`, `stopped`, `too-many-leavers`, `no-members-listed`, `failed`); `syncs` lists the newest 30 runs, newest first, each `{"startedAt","finishedAt","complete","members","signedOut","picksLeft","error"}` (`finishedAt` `null` while it runs); both are absent before the first run. The manifest names the app `HyperDrop (<domain>)` (`HyperDrop` alone past Slack's 35 characters), a bot `HyperDrop` whose messages tab takes no replies, the one redirect address, the user scopes `openid`, `email`, `profile` and the bot scopes `users:read`, `users:read.email`, `chat:write`, `usergroups:read`, `team:read` (required for `team.info` during setup), and `org_deploy_enabled: true`; it never turns PKCE on. An app installed without `usergroups:read` signs people in and lists the workspace's members; only its user groups answer that the scope is missing. |
| `POST /api/login-providers` `{"kind":"<kind>","defaultQuotaBytes":n}` | A kind the server names (`slack`, `google`, `microsoft`, `okta`, `keycloak`, `authentik`, `oidc`) and a quota of at least 0 (0 for no limit), else `400 invalid`, its message listing the kinds; a locked server → `409 provider-not-ready` with `"reason":"code"`, the server without a domain or its web client the same code with that reason. Stores the login off and without credentials → `201 <login>`. One login per server: a second → `409 provider-exists`. |
| `GET /api/login-providers/{id}` | → `200 <login>`; an unknown login → `404 not-found`. |
| `PATCH /api/login-providers/{id}` `{"autoCreate","defaultQuotaBytes","matchDone","enabled","redirectDone","defaultGroups","directoryMatchDone","samlProvider","currentPassword","totp"}` | Any of the first eight (`400 invalid` for none, a quota below 0, `redirectDone` or `directoryMatchDone` other than `true`, or `samlProvider` other than `okta`, `entra`, `google` or `other`). `samlProvider` is a `saml` login's provider choice, which sets its SCIM match (§ SAML, The provider), in the details in use and those waiting alike: waiting details are sealed anew, so the answer's `pending.id` changes; on a login of another kind → `400 invalid`, and one setting another match than the login's while it holds a SCIM token → `409 conflict`, each before any step-up; on a login holding details, in use or waiting, it takes the step-up, and on one with none it takes none. `directoryMatchDone:true` passes the match step of the login's SCIM directory, the one activating it waits for (§ SCIM provisioning, Activating), before any other change is written: a login holding no SCIM token → `400 invalid`, a directory that has sent nobody yet → `409 conflict`; the login's own `matchDone` never passes it. `autoCreate:true` makes an account for a member who signs in and has none; it is refused `409 match-first` while the match step is not done (`matchDone`, stored or sent in the same request) and an account of the Everyone group that is no administrator has no identity at a login: those accounts are matched to their people first (`POST /api/users/{name}/identities`), or the step skipped with `"matchDone":true`. `redirectDone:true` takes the step-up and records the redirect address the login owes its provider (`needsRedirect`) as the one the provider's app takes, which shows the login again; it is refused `409 provider-not-ready` with `"reason":"untested"` (before the step-up) until an administrator's own connect has come back through that address since the server started, and with nothing owed it changes nothing. `enabled` takes the step-up; `enabled:true` is refused `409 provider-not-ready` without verified credentials or with the server unable to host the login. Turning the login off signs out every account that signs in with it alone, never an administrator. Turning it on takes away the password of every linked account that is not an administrator's (an account linked while the login was off kept its password until then); devices already signed in stay signed in, and at a login with no directory each of those accounts' sign-ins is given an end counted from the turn-on, as `renewAt` reads it (`GET /api/me/tokens`). Turning it on, once that is stored, sends the sign-in link to every pick not yet sent it and not found gone from the directory (`leftAt`: such a pick is neither messaged nor named in `notMessaged`), within the messages' 30-second deadline; a message that fails never undoes it, and that pick waits for the next turn-on or resend. Every message to a picked person is first claimed in the database, so two turn-ons at once (a double click, a retried request), or a turn-on and a pick or resend at once, send each person one message. → `200 <login>`, with `"signedOut":n` when `enabled:false` was sent, and `"messaged":n` (how many were sent the link) and `"notMessaged":[subjects]` (the ones it did not reach, absent when none) when `enabled:true` was sent. `defaultGroups` (`["<group id>",…]`, `[]` for none) is the groups an account the login creates joins; a login with none stored reads as none (every account is in Everyone without it), a group that does not exist is `404 not-found` (before any step-up), and every answer carries it as `"defaultGroups"`. |
| `DELETE /api/login-providers/{id}` `{"currentPassword","totp"}` | *Step-up.* A login accounts are bound to → `409 provider-in-use` (before the step-up). → `204`; its picks and paste link go with it. |
| `POST /api/login-providers/{id}/credentials` `{"clientId","clientSecret","rosterToken","slackSigningSecret"?}` or `{"confirmPending":true}` or `{"tenants":[...]}`, or for the other kinds `{"clientId","clientSecret","issuer","tenantId","domains","label","requiredClaim","requiredValue","test"}` | *Step-up.* For `slack`: the typed values (each at most 512 bytes), the values a paste link brought (none waiting → `404 not-found`), or the stored ones (none → `409 provider-not-ready`), each with an optional `"tenants"` (at most 500 workspace ids). The bot token is verified with the provider first: refused → `400 invalid`, naming the provider's own code. Pending values must still reach the workspace they reached when pasted (`pendingWorkspace`; another → `400 invalid`). A workspace install admits its one workspace. An install across an Enterprise organisation answers, without a tick, `200 {"saved":false,"workspace":{...},"choices":[{"id","label"}]}` and stores nothing; each ticked workspace must be one of the choices and answer the provider (`400 invalid`). While accounts are bound to the login, credentials for another workspace than the one they belong to (another organisation, or no ticked workspace in common with the stored ones; cleared credentials keep the stored workspaces) → `409 tenant-mismatch`, before the step-up. Then the step-up, and the credentials, the ticked workspaces, the workspace's name as the login's `label` and the redirect address they were verified with are stored in one write, which checks the workspace again, any pending ones dropped → `200 {"saved":true,"workspace":{"teamId","name","enterpriseId","enterpriseName"},"choices":[...],"provider":<login>}`. For `google`, `microsoft`, `okta`, `keycloak`, `authentik` and `oidc` the body is the app's `clientId` and `clientSecret` (each set, at most 512 bytes) with the kind's own fields, each trimmed: for `google` its `domains` (1 to 20 host names of two labels or more, kept in lower case, none twice); for `microsoft` its `tenantId`, the directory's GUID, kept in lower case (`common`, `organizations` and `consumers` are not a tenant and are refused); for `okta`, `keycloak`, `authentik` and `oidc` the `issuer`, an `https://` address with a host and no user, query or fragment (a trailing `/.well-known/openid-configuration` or slash is dropped; `http://` only on a development server). A `keycloak` issuer is the realm's address and must hold `/realms/<realm>`: what comes before it is kept (the `/auth` prefix, a relative path) and everything after the realm is dropped, a query and a fragment included, so an account console, an endpoint or a discovery address pasted whole is tidied to the realm; the admin console's address (a path holding `/admin/` and `/console`, or the admin API's `/admin/realms/`), an address naming no realm and the `master` realm are refused. An `authentik` issuer is the application's and must hold `/application/o/<slug>`: what comes before it is kept and everything after the slug dropped (the trailing slash authentik's issuer carries comes back from its discovery document, below); a slug authentik's addresses shared by every application use (`authorize`, `token`, `userinfo`, `introspect`, `revoke`, `device`) and an address naming no slug are refused. For both, the address needs a scheme and a host, and a path the cut would change the meaning of (a `.` or `..` segment anywhere in it, or a `%2F` or a `;` inside a segment it keeps) is refused; the refusals of either show the kind's own example address. A `label` of at most 60 bytes on one line, which an `oidc`, `keycloak` or `authentik` login must have, since it names the login on the sign-in page (by default a Google Workspace login's first domain and an Okta login's issuer host). For `oidc` and `authentik` an optional `requiredClaim` (at most 128 bytes) with its `requiredValue` (at most 512 bytes, on one line), both or neither; for `keycloak` the two are required, since a realm lets every one of its users into every client, and the claim's name holds no dot (Keycloak nests a claim so named, like `realm_access.roles`, and the server reads only a claim at the top of the ID token: a Group Membership mapper's `groups` is the claim to name); none of the three takes as its claim one that describes the sign-in rather than the person (`iss`, `aud`, `azp`, `sub`, `typ`, `nonce`, `iat`, `exp`, `nbf`, `auth_time`, `at_hash`, `c_hash`, `acr`, `amr`, `sid`, `jti`: "The claim <name> describes the sign-in, not the person, so it cannot decide who signs in. Name a claim your provider sets for the people this login lets in, like groups."); the other kinds take none. A field the kind does not take (`rosterToken`, `tenants`, `confirmPending` or another kind's) or a value it refuses → `400 invalid`. Then a locked server → `409 provider-not-ready` (`"reason":"code"`), the server unable to host the login → `409 provider-not-ready`, and the issuer's discovery document is read (Google's `https://accounts.google.com`, Microsoft's `https://login.microsoftonline.com/<tenantId>/v2.0`, or the typed issuer): no answer, or an issuer at an address the server's login client refuses (one that is not public, unless `HYPERDROP_LOGIN_PRIVATE_HOSTS` names its host, [configuration](configuration.md#environment-variables)) → `503 provider-unavailable`, as is an answer other than `200`; an address answering `200` with no discovery document (not a JSON object, or one naming no issuer) → `400 invalid`; a document reporting another issuer → `400 invalid` naming it (one that differs by a trailing slash alone is taken as reported); a document naming an `authorization_endpoint`, `token_endpoint` or `jwks_uri` that is not `https://` (`http://` only on a development server) → `400 invalid`, naming neither the field nor the address; a document that leaves out any of the three → `400 invalid` ("This address does not answer as a complete OpenID Connect issuer. Check the address and try again."); a document whose `id_token_signing_alg_values_supported` names only algorithms signed with the client secret (the server verifies only RS, PS, ES and EdDSA; a document naming none is taken) → `400 invalid`, for an `authentik` login "authentik signs this application's tokens with its client secret. Choose a Signing Key on the provider, like the authentik Self-signed Certificate, then save again." and for every other kind "This provider signs its tokens only with the client secret. Choose a signing key for the app in your provider, then save again."; an `authentik` document reporting an issuer whose path is empty or `/` (the provider's global Issuer mode) → `400 invalid` ("This authentik provider gives every application the same issuer. Set its Issuer mode to the one based on the application slug, then save again.") in place of the reported issuer. Then the step-up, and the credentials replace whatever waits in the pending slot → `200 {"pending":true,"provider":<login>}`. The live credentials, their verification, on or off and the provider built from them are untouched until a test sign-in proves the pending ones (`POST …/test`). With `"test":true` (these six kinds alone; a `slack` login → `400 invalid`) the same request also starts that test sign-in, for exactly the credentials it saves, under its one step-up: after the lock, a device token → `400 web-session-only`, as on `POST …/test`; then its place among the sign-ins in flight, taken before the issuer is asked and capped as a sign-in's (`429 locked-out`, `503` past the server's cap); then the steps above, nothing saved when one refuses; then the credentials are saved and a sign-in in flight naming the caller and that save is stored as `POST …/test` stores one, with `__Host-hd_login` set → `200 {"pending":true,"provider":<login>,"url"}` (`Cache-Control: no-store`), `url` being the provider's page the web client sends the browser to. When the sign-in cannot start once the credentials are saved, that is the answer and no sign-in is in flight: the provider cannot be reached → `503 provider-unavailable`, or the server already holds as many stored sign-ins in flight as it takes → `503` with `Retry-After`, and the credentials stay pending, so `POST …/test` starts the test again; another save replaced them in the pending slot since, even with the same values → `410 login-expired`, and what waits there is that later save (possibly pasted), not this request's, so the administrator reads what waits (`pending`) before testing it. Every refusal after the save carries `"saved"`, the digest of the save this request made (what `pending.id` named while it waited): the same as the login's `pending.id` when it still waits, another after `login-expired`; a refusal before the save carries none, and nothing of this request's was saved. Without `"test"` no sign-in starts and the answer has no `url`. |
| `DELETE /api/login-providers/{id}/credentials` `{"currentPassword","totp"}` | *Step-up.* Drops the credentials, the pending ones and the verified redirect address, turns the login off (new credentials admit nobody until it is turned on again), keeps the workspaces, and signs out every account that signs in with the login alone. It also revokes the login's SCIM token, which makes the groups its directory pushed ordinary groups as a revoke does, and takes its directory to `none`, so the sign-ins it leaves, an administrator's through the login included, end on a schedule again → `200 {"signedOut":n}`. |
| `POST /api/login-providers/{id}/directory` `{"active":false,"currentPassword","totp"}`, or `{"active":true,"signOut":n,"currentPassword","totp"}` for a login whose kind takes SCIM | *Step-up.* Changes the login's directory, `Cache-Control: no-store`. An unknown login → `404 not-found`. A login whose kind takes SCIM (Microsoft Entra ID, Okta, authentik, OpenID Connect) turns its pushed directory on and off ([§ SCIM provisioning](#scim-provisioning), Activating): a `key`, or a body without `active` → `400 invalid`. `{"active":true,"signOut":n}` activates it, in order: no `signOut`, or one below 0 → `400 invalid`; a locked server → `409 provider-not-ready` with `"reason":"code"`; no SCIM token → `409 provider-not-ready` ("Create the SCIM token first."); then the step-up; then credentials not verified → `409 provider-not-ready` with `"reason":"test-first"`, the caller not one of the people the directory pushed (active, with a usable id, tied to the caller's account) → `"reason":"mapping"`, the directory's match step not passed (`directory.matchDone`, set by `directoryMatchDone`) → `"reason":"match-first"`, and a `signOut` other than the accounts activating signs out now → `409 conflict` with `"signOut":<now>`, each changing nothing → `200 {"provider":<login>,"signedOut":n,"made":n,"groups":n}`; a directory already `active` is left as it is. `{"active":false}` deactivates it: a directory that is not `active` → `400 invalid`; then the step-up, and the directory goes back to `connecting` → `200 {"provider":<login>}`, with no unlock code. For every other login, in order: a Keycloak login (its kind's directory is pushed, and takes no SCIM) or a Slack login (its directory comes with its credentials) → `400 invalid` whatever the body; a `key` (no kind takes one), any body but `{"active":false}`, or a login whose directory `state` is `none` → `400 invalid`. Then the step-up, and the directory goes to `none`: the sign-ins the login made end on a schedule again, counted from then (`sessionLimit`) → `200 {"provider":<login>}`. Needs no unlock code. |
| `POST /api/login-providers/{id}/scim-token` `{"currentPassword","totp"}` | *Step-up.* Mints the token the company's directory pushes with ([§ SCIM provisioning](#scim-provisioning)), `Cache-Control: no-store`. In order: an unknown login → `404 not-found`; a login whose kind takes no SCIM (Slack, Google Workspace, Keycloak) → `400 invalid`; a locked server → `409 provider-not-ready` with `"reason":"code"`; details waiting in the pending slot whose `scimMatch` differs from the live details' → `409 conflict` ("Test or discard the waiting details first: they change how people are matched."), since adopting them would change how the pushed people are tied to sign-ins under the token, judged again in the write that stores the token, so details saved while the step-up is checked refuse it the same way; then the step-up. It needs no verified credentials. The token is `hdscim_` and 43 base64url characters (32 random bytes); the server keeps its SHA-256 alone. A new token replaces the one the login holds, which stops working at once, a request it admitted that has not yet written included (every write checks the token in its own transaction: `401`, nothing written); a login whose directory is `none` goes to `connecting`, any other keeps its state; and every address the SCIM lockout holds is let go, so a provider given the new token is served at once → `200 {"url","token","provider":<login>}`, `url` being the endpoint's address. The token is answered here alone: no other answer, refusal, audit entry or log line carries it, its hash or its prefix. |
| `DELETE /api/login-providers/{id}/scim-token` `{"currentPassword","totp"}` | *Step-up*, with no unlock code. `Cache-Control: no-store`. An unknown login → `404 not-found`; a login holding no SCIM token → `400 invalid`; then the step-up. The token stops working at once and the directory goes to `none`, the sign-ins the login made ending on a schedule again, counted from then; the pushed people stay, and a later token's `counts` count them; in the same write every group the directory pushed becomes an ordinary group, its members kept, no longer `managed`, that administrators edit by hand until a later token's activation takes it back (§ SCIM provisioning, Activating) → `200 {"provider":<login>}`. Nobody is signed out, and the people the directory turned away can sign in again while the identity provider still lets them: with no directory, a sign-in admits whoever the provider proves. |
| `GET /api/login-providers/{id}/scim-people` `?state=&after=&limit=` | The people the login's SCIM directory pushed, sorted by `userName` in any case, with or without a token → `200 {"people":[{"id","userName","displayName","email","active","state","account","tiedId","sentId","conflictReason"}],"next"}`. `id` is the person's SCIM id, `active` whether the directory calls them active, `account` the account tied to them at the login (`""` for none), and `state` the first that holds of `conflict` (the id the directory sends now differs from the one they were first tied by, or, on a login that ties people by `userName`, the person was made active again after more than 30 days inactive), `inactive`, `no-id` (nothing usable to tie them to a sign-in by) and `member`. A person in `conflict` also carries `tiedId`, the id their account is tied by now, and `sentId`, the id the directory sends now, which `"samePerson":true` ties that account to, and `conflictReason`, why: `match` (the id sent moved) or `returned` (made active again after more than 30 days inactive, where `sentId` may equal `tiedId`); the three are absent in every other state. `state` narrows the list to one of the four; `limit` is how many a page holds, 100 when absent and at most 200 (a larger one is held to 200); `after` is the `next` of the page before, `next` being present while more people follow. An unknown login → `404 not-found`; a login whose kind takes no SCIM → `400 invalid`; any other `state`, a `limit` that is no whole number above 0, an `after` that is no SCIM id, or one naming a person no longer pushed (the list changed: start it again) → `400 invalid`. |
| `POST /api/login-providers/{id}/scim-people/{scimId}/resolve` `{"samePerson","currentPassword","totp"}` | *Step-up*, with no unlock code. Decides a pushed person in `conflict`, `Cache-Control: no-store`. With `"samePerson":true` the account tied to them stays theirs, now tied to the id the directory sends; with `false` that account is untied from the login and the id the directory sends is a new person, who gets an account of their own while the directory is `active`. In order: an unknown login → `404 not-found`; a login whose kind takes no SCIM → `400 invalid`; a `scimId` that is no SCIM id → `404 not-found`; no `samePerson` → `400 invalid`; then the step-up; a person not pushed or not in conflict → `404 not-found`; an id the directory sends that cannot identify anyone, or that another pushed person is tied to → `409 conflict`; one another account is tied to → `409 identity-taken` → `200 {"person":{...}}`, the person as the list answers them. |
| `POST /api/login-providers/{id}/test` `{"pending","currentPassword","totp"}` | *Step-up*, from a web session only (a device token → `400 web-session-only`). Proves the credentials waiting in the login's pending slot, where a Google Workspace, Microsoft Entra ID, Okta, Keycloak, authentik or OpenID Connect login's saved credentials wait, by the administrator signing in through the provider with them; the login's being off or unverified does not matter. An unknown login → `404 not-found`; a locked server → `409 provider-not-ready` with `"reason":"code"` (above); nothing pending, or a login of a kind whose credentials are proven otherwise (Slack) → `409 provider-not-ready`; no step-up → `403 step-up-required`, before the provider is asked; `pending` names the save the page shows, the login's `pending.id` (required: none → `400 invalid`), and a save or a paste that replaced it since → `409 pending-changed` ("Other details wait now. Check them before you test."), before the step-up counts, before a place among the sign-ins in flight is taken and before anything is stored, so the administrator reads what waits before testing it; then its place among the sign-ins in flight, taken before the provider is asked and capped as a sign-in's (429 `locked-out`, 503 past the server's cap); the provider, built from the pending credentials each time and never from a remembered failure, cannot be reached → `503 provider-unavailable`. Then the step-up, and a sign-in in flight naming the caller and the pending save it was built from is stored from the pending credentials, holding the person to their tenants, with `__Host-hd_login` set → `200 {"url"}`, the provider's page the web client sends the browser to. Its callback (`GET /login/{id}/callback`) mints no session, no token and no device approval and reads the pending slot once. When the provider proves a person in the pending tenants, the caller still an administrator who can sign in, and the server unlocked: a caller with no identity at the login is bound to the person (`identity-taken` when the person is another account's), a caller bound to someone else is refused `other-person`, and in one write the pending credentials become the login's, verified now with the redirect address the test used, and the browser lands on `/app/admin/teams/logins?tested=<id>`. Any refusal lands on `/app/admin/teams/logins?login=<code>` (`cancelled`, `login-mismatch`, which counts on the callback lockout like a sign-in's, `no-access` with its `reason`, `identity-taken`, `other-person`, `login-expired` when the pending slot was saved again since the test started, even with the same values, before the provider is asked and counted as no guess, `tenant-mismatch`, `conflict` when the pending details carry another `scimMatch` than the live ones while the login holds a SCIM token, `provider-unavailable`, `provider-not-ready`) with the pending credentials still pending. A login that is on keeps signing people in with its current credentials until a test succeeds, and its accounts keep their sign-ins after it. A save with `"test":true` (`POST …/credentials` above) starts the same test in the same request, for the credentials it saves. |
| `POST /api/login-providers/{id}/setup-link` `{"currentPassword","totp"}` | *Step-up.* A paste link for whoever creates the provider's app, for a login of any kind, valid 7 days, one use, replacing the previous one → `200 {"url":"https://<domain>/app/login-setup/<link>","request":"<the text to send them>"}`, `Cache-Control: no-store`. The text names the product (Google Workspace, Microsoft Entra ID, Okta, Keycloak or authentik; an `oidc` login's label, or "OpenID Connect" before it has one), what the app is created with (for `slack` the link that creates it from its manifest; for `google`, `microsoft`, `okta`, `keycloak`, `authentik` and `oidc` its redirect address and start address, in the words of the product's console for `keycloak` and `authentik`) and the paste link. The link is answered here alone; the server keeps its hash. Minting one changes nothing the login signs people in with. |
| `GET /api/login-providers/{id}/members` `?q=&cursor=&tenant=` | One page of the directory of a workspace the login admits (its first when `tenant` is not named; another → `400 invalid`), from `cursor`, holding only the people the membership rule admits (no guests, bots, invites or deactivated people), narrowed to those whose name or email contains `q` (a search reads on, page after page, until 200 people match, five directory pages are read or the directory ends) → `200 {"members":[{"subject","displayName","realName","email","tenant","state","account"}],"nextCursor"}`; `state` is `account` (with the account's name), `picked` or `none`. A login without credentials, or with no directory to list (any kind but Slack) → `409 provider-not-ready`. |
| `GET /api/login-providers/{id}/picks` | → `200 {"picks":[{"subject","displayName","email","quotaBytes","pickedBy","pickedAt","messagedAt","leftAt"?}]}`, oldest first; `leftAt` is when the daily sync found the person gone from the directory, absent while they are a member. |
| `POST /api/login-providers/{id}/picks` `{"subjects":[...],"quotaBytes":n}` | One to 50 people, one quota for each new pick (`400 invalid` otherwise). A login without credentials, or with no directory to read the people from (any kind but Slack) → `409 provider-not-ready`. Each is answered `has-account` (with `account`) when an account is bound to them; `picked` when already picked, that pick kept as it is (its quota, who picked them and when, whether they were sent the link) and nothing sent; `not-a-member` when the directory does not call them a member now; and `picked` otherwise. The directory not answering → `503 provider-unavailable`, nobody picked. A pick is stored only when the person is not picked yet, and only the picks a request stored are sent the link by it. With the login on (read once the picks are written), each new pick is sent the sign-in link `https://<domain>/app/sign-in` as a message from the app, and a pick whose message failed stays; with it off, new picks wait and turning the login on sends them the link (`"heldUntilOn":true`). `messaged` says whether each picked person has been sent the link → `200 {"results":[{"subject","result","account","messaged"}],"notMessaged":[the picked subjects not sent the link while the login is on],"signInURL","heldUntilOn"}`. A picked person's first sign-in makes their account with the pick's quota. |
| `POST /api/login-providers/{id}/picks/{subject}/message` | Sends the picked person the sign-in link again → `200 {"messaged":true}`. A login that sends no messages (any kind but Slack) or holds no credentials → `409 provider-not-ready`, whoever is named; then not picked → `404 not-found`; the login off → `409 provider-not-ready` (turning it on sends the link); a pick the daily sync found gone from the directory (`leftAt`) → `409 conflict`, and nothing is sent; within a minute of the last message to them, or while another send to them is under way → `429 rate-limited` with `Retry-After`; not sent → `503 provider-unavailable`. |
| `DELETE /api/login-providers/{id}/picks/{subject}` | Removes the pick → `204`, also for someone not picked. |
| `GET /api/login-providers/{id}/announcement` | → `200 {"text"}`: what to post to the company when the login makes accounts on its own (`autoCreate`), naming the server and its sign-in page `https://<domain>/app/sign-in`. It is answered whether or not the login makes accounts; the text is for when it does. |
| `GET /api/login-providers/{id}/usergroups` | The user groups of the login's ticked workspaces, for the picker of a group that follows one ([§ Groups that follow a user group](#groups-that-follow-a-user-group)) → `200 {"userGroups":[{"id","handle","name","members"}]}`: each once (an organisation-wide one under the first ticked workspace that lists it), sorted by handle, without disabled ones; `id` (`"<workspace id>/<user group id>"`) is what a follow names, and `members` the directory's own count. A plan without user groups → `200 {"userGroups":[],"unavailable":"plan"}`; an app installed without `usergroups:read` → `200 {"userGroups":[],"unavailable":"scope"}`. The directory not answering within 20 seconds, or limiting the rate → `503 provider-unavailable`, with `Retry-After` when it named a wait. A login that is off, unverified or of a kind without user groups → `409 provider-not-ready`; an unknown login → `404 not-found`. |
| `GET /api/web/login-setup/{token}` | No auth; the web client served, and the request its own (same-origin with the web client's header, as a sign-in step: 403 `web-session-refused` otherwise, before a link can count as a guess; the `POST` the same). The paste page's read → `200 {"server","name","kind"}`, `Cache-Control: no-store`: the server's name, the login's name as its sign-in button shows it, and its kind; for `google`, `microsoft`, `okta`, `keycloak`, `authentik` and `oidc` also `"redirectUrl"` and `"startUrl"`, the addresses the provider's app is created with, and for `slack` `"workspaceHint"`, the workspace the login already names (`""` for none). It names nothing of the credentials the login holds or waits on. A link that is unknown, spent or expired → `410 login-expired`, the same answer for each, counted as a wrong guess on the address's **paste-page lockout**, a key of its own beside the address's password sign-in key with the same limit and block (10 wrong in an hour block it for 12 hours, `429 locked-out`, every paste-page request from the address refused meanwhile). |
| `POST /api/web/login-setup/{token}` `{"clientId","clientSecret","rosterToken","slackSigningSecret"?,"issuer","tenantId","domains","label","requiredClaim","requiredValue"}` | No auth; the same link refusals, answered before anything else, and on a locked server `409 provider-not-ready` (`"reason":"code"`). The body is decoded strictly and takes the fields of the link's login kind, shaped as `POST /api/login-providers/{id}/credentials` shapes them: for `slack` `clientId`, `clientSecret` and `rosterToken`, each set and at most 512 bytes; for `google`, `microsoft`, `okta`, `keycloak`, `authentik` and `oidc` the client id and secret with the kind's own fields (`domains`, `tenantId`, `issuer`; for `oidc` and `authentik` `issuer`, `label` and optionally `requiredClaim` with `requiredValue`; for `keycloak` `issuer`, `label`, `requiredClaim` and `requiredValue`). A field no kind takes → `400`, a field the kind does not take or a value it refuses → `400 invalid`, each counted as a wrong guess on the paste-page lockout; nothing is fetched before. The provider is then asked: the Slack bot token is verified, the other kinds' issuer's discovery document read (refused, including a document naming an endpoint that is not `https://`, leaving one of the three out or signing only with the client secret, → `400 invalid`; no answer → `503 provider-unavailable`; neither counted). After an issuer read that failed either way, the link's issuer is not read again for 5 seconds (a Slack paste is not held back): a paste inside that wait, or one while the link's read runs, → `429 locked-out` with `Retry-After`, nothing fetched and no guess counted (a value the shape refuses is still `400 invalid`). The values are stored, sealed, as the login's pending credentials, replacing any waiting there, which spends the link → `200 {"workspace":"<name>"}` for `slack` (the workspace they reach is its `pendingWorkspace`), `200 {"pending":true}` for the other kinds. The login's live credentials, verification, on or off and the provider built from them are untouched: an administrator confirms Slack's (`{"confirmPending":true}` above), and only the administrator's test sign-in (`POST /api/login-providers/{id}/test`) makes the other kinds' the login's own. A refused paste leaves the link unspent; no answer carries a pasted secret. |

### Signing a computer in with a phone

A desktop app signs in to an account with a phone already signed in to it, the browser's flow
above with a device token at the end. The computer asks for a request **bound to the username
typed there** and shows its code as a QR code; a phone of that account claims it, the computer
shows a two-digit number, the phone's owner types it on the phone, and the computer's next poll
collects an ordinary device token. Requests live in memory only, in a book of their own: a
browser's request is never claimed, polled or approved here, nor the reverse. A restart forgets
every one, and so does turning the switch off.

The code is `hddesk1.` followed by the same payload as `hdweb1.`. Every route needs an
`X-HyperDrop-Client` header naming a version and a system, judged before anything else
(`400 client-required` without one), so every one of them is under the version window. The
unauthenticated routes answer installed apps only: with an `Origin` or `Sec-Fetch-Site` header,
or the `web` system → `403 desktop-sign-in-refused`. Then the [version window](#versions-and-the-client-header), the
switch (`desktopSignIn` in [server settings](#updating-the-server), on unless turned off;
`403 desktop-sign-in-off` while off) and the sign-in lockout apply, in that order. Bodies are
decoded strictly. A device token that a phone signed in this way never approves any sign-in: not
a computer, a browser, or a phone through a device link (`403 desktop-sign-in-refused`). Signing
the approving device out, by anyone including itself, signs out every computer it signed in this
way (`DELETE /api/me/tokens/{id}`, [Your account](#your-account)).

From contract 1.6 a computer also signs in phone first, typing only the server's address. It makes a one-time Ed25519 key pair and shows `hddesk2:` followed by unpadded base64url of `{"k","l","p"}` (the public key, unpadded base64url; its label; `macos`, `windows` or `linux`). The phone that scans it expects that key on its own server (`POST /api/me/desktop-sign-ins/expect`) and shows its server's address; the computer, told the address, arrives there and proves the key (`POST /api/auth/desktop-sign-in/arrive`). The arrival is a claimed request from then on: the computer polls it, and the phone reads it (`GET /api/me/desktop-sign-ins/{id}`) and approves or denies it, through the routes below. A client sends these three routes only to a server of contract 1.6 or newer.

Expectations and burned keys live in memory only, like every request here: a server that restarts forgets them all, while a computer's code stays valid on the computer for up to 5 minutes. After a restart a key that was burned can be expected again, and an expectation the phone had is gone, so the computer's arrival answers `no-expected-sign-in` and its window asks for a new code. What still stands between a code seen over a shoulder and a signed-in computer is the proof (only the computer holds the private key) and the number the person types on the phone, which the approve judges.

| Call | Behaviour |
|---|---|
| `POST /api/auth/desktop-sign-in` `{"label","username"}` | No auth; the conditions above. → `201 {"id","pollSecret","code","expiresAt"}`, `Cache-Control: no-store`, `expiresAt` 2 minutes from now. `username` is the account's name as typed to sign in, matched with ASCII letters lowered; a name no account can have → `400 invalid`. Any other name gets the same answer whether or not an account has it, is suspended or is an administrator's. `label` is what the computer calls itself: control and format characters are removed, whitespace collapsed, and it is cut to 40 characters (`Computer` when nothing is left). An address key holds at most 3 live requests, an IPv6 /48 at most 32 and an IPv6 /32 at most 128: past any → `429 locked-out` with `Retry-After`. A server holding 4,096 → `503` (no code) with `Retry-After`. |
| `POST /api/auth/desktop-sign-in/poll` `{"id","pollSecret"}` | No auth; the same conditions. → `202 {"state":"waiting"}`, then `202 {"state":"claimed","number"}` (the number to show, 10-99), then once approved `200 {"token","user"}`, exactly as login answers. The token is labelled `Phone sign-in: <label>`, carries the request's system as its `clientPlatform`, and lists with `method:"phone"` and `approvedBy` in `GET /api/me/tokens`. The poll that collects it spends the request first, and the mint checks again: the approving device still signed in, not a web session and not itself signed in by phone, and the account active, else `410 desktop-sign-in-expired`; an administrator's account → `403 desktop-sign-in-admin`; the approving device past its daily limit → `429 desktop-sign-in-limit`; the account at its device limit → `409 too-many-devices` (no device is signed out to make room). An account bound to a company login gets its token only once the login's directory calls the person a member, asked at this poll: anyone else → `403 not-a-member`, no answer → `503 provider-unavailable`, the request spent either way (a login with no directory asks nothing). Unknown, lapsed, burned, denied, spent or a wrong `pollSecret` → `410 desktop-sign-in-expired`. A poll is never counted on the lockout. |
| `POST /api/me/desktop-sign-ins/claim` `{"secret","currentPassword"?}` | A device token (a web session is refused `401 web-session-refused`), not itself signed in by phone (`403 desktop-sign-in-refused`), with the switch on (`403 desktop-sign-in-off`), of an account that is not an administrator's (`403 desktop-sign-in-admin`), which signed in fewer than 3 computers in the last 24 hours (`429 desktop-sign-in-limit`), judged in that order before the body is read. The proof of the owner comes last, asked and answered as the browser's claim asks it ([§ Signing a browser in with a phone](#signing-a-browser-in-with-a-phone): `403 device-too-new` without `currentPassword` from a token younger than 24 hours on an account without a second factor; with it, contract 1.12, `401 wrong-password` or `429 locked-out`), so a request an earlier refusal answers counts no password guess. The first claim of a waiting request draws its number and gives it 5 minutes → `200 {"id","label","platform","address","sameNetwork"}`: what the computer calls itself and its system (its own claims), the address it asked from, and whether the phone claims from the computer's address key. Another account's claim → `410 desktop-sign-in-expired` and leaves the request untouched. A second claim by the right account burns it, and a claim burns every other computer request the account claimed. Unknown, lapsed or burned → `410 desktop-sign-in-expired`. |
| `POST /api/me/desktop-sign-ins/{id}/approve` `{"number","totp"}` | As the browser's approve: a different number → `409 device-link-wrong-number` and the request is burned; an account with a second factor gives its code (`401 totp-required`, `401 totp-invalid`, the request left claimed). → `204`. Otherwise `410 desktop-sign-in-expired`. |
| `POST /api/me/desktop-sign-ins/{id}/deny` `{}` | The token that claimed it: burns the request → `204`; otherwise `410 desktop-sign-in-expired`. |
| `POST /api/me/desktop-sign-ins/expect` `{"key","label","platform","currentPassword"?}` | Contract 1.6, phone first: the phone that scanned a computer's `hddesk2:` code expects that computer. Asked of the phone exactly what the claim asks (the token, the switch, the account, the daily limit, in the claim's order). `key` is the computer's Ed25519 public key, unpadded base64url in its one spelling (32 bytes, unused trailing bits zero, else `400 invalid`); `platform` is `macos`, `windows` or `linux` (else `400 invalid`); `label` is kept as the claim keeps it. The proof of the owner is asked last, after `key` and `platform` are judged, as the claim asks it (`currentPassword`, contract 1.12: `403 device-too-new` without it, `401 wrong-password`, `429 locked-out`); a refused proof expects nothing. → `201 {"id","expiresAt"}`, `expiresAt` 5 minutes from now, as long as the computer shows its code. A key some live request already expects burns that request and the key: two phones scanned one code, so neither signs the computer in. That expect, and every later expect of the key from any account for 10 minutes (the longest its request could have lived), answer `410 desktop-sign-in-expired`; a burned key's arrival is `no-expected-sign-in`. A phone-first request the phone denies, or replaces with another expect or a claim, burns its key the same way, and so does a wrong number at the approve. Each burned key is charged to the account whose action burned it; an account holding 8 that are still burned is refused `429 desktop-sign-in-attempts` on every expect until they are forgotten, before anything else, so it can neither burn another account's request nor be charged a burn. Burned keys count against the 4,096 the server holds. An expect burns every other computer request the account claimed or expects. A server holding 4,096 requests → `503` (no code) with `Retry-After`. |
| `GET /api/me/desktop-sign-ins/{id}` | Contract 1.6: the expecting token reads its request. → `202 {"state":"expected"}` until the computer arrives, then `200 {"state":"arrived","id","label","platform","address","sameNetwork"}`: the label the code carried, the system the arriving computer's client header names, the address it arrived from, and whether the phone reads from the computer's address key. The number the computer shows is never in the answer: the person types it on the phone, which approves with it or denies through the two routes below, the approve judging it exactly as for a claim (a different number → `409 device-link-wrong-number`, the request burned). Another token's, lapsed, burned, denied or spent → `410 desktop-sign-in-expired`. `Cache-Control: no-store`. |
| `POST /api/auth/desktop-sign-in/arrive` `{"key","proof"}` | No auth, contract 1.6; the conditions above. The computer arrives at the address the phone showed: `proof` is an Ed25519 signature, unpadded base64url, by the key's private half over `hddesk2-arrive\n<serverID>\n<key>`, `serverID` being `GET /api/health`'s. → `200 {"id","pollSecret","number"}`: the expected request becomes a claimed one, given 5 minutes, recording the address the computer arrived from, and the computer polls it with `POST /api/auth/desktop-sign-in/poll` as any request. A key no live request expects (a burned one among them), one that ran out, was denied or already arrived, a malformed key or proof, and a proof that does not verify all answer the one `404 no-expected-sign-in`, counted on the sign-in lockout as a wrong guess. |

### Signing an app in with a company login

Contract 1.9. On a server with a company login set up, an installed app (a desktop app, the
command line, a phone) signs in the way the web client does: it asks the server for a request,
opens the system browser at the request's `url`, the person signs in at the provider and says yes
on this server's confirm page, and the app collects an ordinary device token by polling. An app
learns which logins it can offer from `loginProviders` in [`GET /api/health`](#health). The
approval alone signs nothing in: the app must also prove it is on the device where the browser
said yes, by the request's **return**, which it names when it asks:

- `{"kind":"loopback","port":N}` (a desktop app, the command line), `N` from 1024 to 65535: on
  the yes the server mints a `proof` (32 random bytes, hex) and the browser is sent to
  `http://127.0.0.1:<N>/hyperdrop/signed-in?id=<id>&proof=<proof>`, where the app listens.
- `{"kind":"app"}` (the `ios` and `android` systems only): the same proof, sent to
  `hyperdrop://signed-in?id=<id>&proof=<proof>`, which the phone's sign-in sheet hands back to the
  app.
- `{"kind":"code"}` (a device with no browser): the create answers a `code` of 8 characters of
  `ABCDEFGHJKMNPQRSTUVWXYZ23456789`, which the app shows as `XXXX-XXXX` and the person types on the
  confirm page (case and the dash do not matter; a third wrong code ends the request). Off unless
  an administrator turns on `codeSignIn` in [server settings](#updating-the-server).

The server builds the address the browser is sent to from those two templates alone; nothing an
app sends is ever a redirect target. The poll that collects the token sends the `proof` (kind
`code`: none). A `proof` that is not the approval's ends the request, and so does any `proof`
sent before the approval; an approved request polled without one stays `waiting`. Another app
that learns `id` and `proof` mints nothing without the poll secret.

Requests live in memory only: a restart forgets every one. A request lives 10 minutes from its
create, and an approved one stays collectable for at least 2 minutes after the approval. An
address key (an IPv6 address by its /64) holds at most 3 live requests, an IPv6 /48 at most 32
and an IPv6 /32 at most 128; the server holds at most 4,096. The three routes need an
`X-HyperDrop-Client` header naming a version and a system (`400 client-required` without one), and
answer installed apps only: an `Origin` or `Sec-Fetch-Site` header, or the `web` system →
`403 client-required`. Then the [version window](#versions-and-the-client-header) and the sign-in
lockout apply, in that order, and bodies are decoded strictly. No route here counts a wrong guess
on the lockout. Every answer carries `Cache-Control: no-store`.

The browser's half: the browser runs the [web flow of a company login](#signing-a-browser-in-with-a-company-login)
from the request's `url`, and every step that would sign the browser in parks the sign-in at
`device` for the account instead: the callback (a bound member without a second factor, a picked
person, whose account is made without a session) lands on `/app/sign-in?step=device`, and the
code step, the choose step's `create:true` and the parked connect answer `200 {"next":"device"}`.
The parked connect counts the second factor as passed only when the password sign-in before it
came after the account's factor was confirmed.
Every refusal on the way is the web flow's own, and no web session or `__Host-hd_known` cookie is
ever set. The confirm page then reads and answers the request through the two routes below,
with the web client served, from the web app's own requests
(the cookie's conditions, [§ Web sessions](#web-sessions); `403 web-session-refused` otherwise),
by the `__Host-hd_login` cookie, with `Cache-Control: no-store`, and each acts only on an app's
sign-in (any other sign-in → `410 login-expired`). Neither ever answers the typed
code, the poll secret, or a proof other than the one `returnTo` carries. Requests live in memory
and the parked sign-in in the database, so after a restart the confirm page answers
`410 browser-sign-in-expired`, never a session. The account's sign-in meter counts an app's
sign-in as it counts a browser's: the callback and the code step refuse an account past it
(`locked-out`), and the yes refuses it too and counts one.

| Call | Behaviour |
|---|---|
| `POST /api/auth/browser-sign-in` `{"provider","label","return"}` | No auth; the conditions above. → `201 {"id","pollSecret","url","expiresAt"}`, plus `"code"` for kind `code`; `expiresAt` 10 minutes from now, `url` the login's start `https://<domain>/login/<provider>/start?device=<id>`. `provider` is a login's `id` from `loginProviders`; `label` is what the app calls itself, kept as a computer's label is ([above](#signing-a-computer-in-with-a-phone)). After the conditions, in order: a `return` that is missing, of another kind, a loopback port outside 1024 to 65535 or missing, a `port` on another kind, or kind `app` from a system other than `ios` or `android` → `400 bad-request`; a login that cannot sign anyone in now (unknown, off, unverified, owing its provider a new redirect address, no domain, the web client not served) → `409 provider-not-ready`; kind `code` while the administrator's switch is off → `403 code-sign-in-off`; past an address cap → `429 locked-out` with `Retry-After` naming when the oldest of that address's requests runs out; a server holding 4,096 → `503` (no code) with `Retry-After`. |
| `POST /api/auth/browser-sign-in/cancel` `{"id","pollSecret"}` | No auth; the same conditions. Ends the request and frees its place under the address caps → `204`, also when `id` and `pollSecret` name none (a wrong `pollSecret` changes nothing). Every app calls it when the person cancels. |
| `POST /api/auth/browser-sign-in/poll` `{"id","pollSecret","proof"}` | No auth; the same conditions. Apps poll every 2 seconds. → `202 {"state":"waiting"}` until the request is approved and proved, then `200 {"token","user"}`, exactly as login answers. A poll of an approved request first reads whether its login still signs people in (as at the create); a read that fails answers its error and keeps the request for the next poll. The poll that collects then spends the request: the login must still sign people in, the person must still be bound to the account, and the account must be active, its sign-in on and below its device limit: the login no longer ready or the person unbound → `410 browser-sign-in-expired`; suspended or expired → `403 no-access` (`"reason":"suspended"`), sign-in off → `403 no-access` (`"reason":"signed-off"`); at the device limit → `409 too-many-devices` (no device is signed out to make room). Unknown, lapsed, denied, cancelled, spent, ended by a wrong `proof` or a third wrong code, or a wrong `pollSecret` → `410 browser-sign-in-expired`. The token is labelled with the app's own `label`, carries the request's system as its `clientPlatform`, and lists with `method:"provider"` in `GET /api/me/tokens`; the [membership recheck](#signing-a-browser-in-with-a-company-login) signs it out with the person's other sign-ins. An administrator signs in this way as anyone else. An account with a confirmed second factor at the poll gets a token only when it passed that factor in the browser flow that approved the request (the code step, or the password sign-in before a parked connect), and is otherwise refused `401 totp-required`, the request spent: a factor enrolled after the yes mints nothing. A kind `code` request while the administrator's switch is off → `410 browser-sign-in-expired`. A request the browser ended because an administrator tried to sign it in by typed code answers its next poll with the browser's refusal, `403 no-access` (`"reason":"admin-needs-password"`), and is spent (a later poll → `410 browser-sign-in-expired`); it frees its place under the address caps at the refusal. Every other refusal of the person leaves the request waiting until it lapses or the app cancels it. A device signed in by a typed code is listed with `approvedBy` `a browser with a typed code` in [`GET /api/me/tokens`](#your-account) and announced to the account's other devices (`deviceSignedIn`, [§ Push notifications](#push-notifications)); a loopback or app return, which comes back to the device the browser said yes on, names no approver and is not announced. |
| `GET /api/web/login/device` | No auth; the confirm page's conditions above. Reads the sign-in `__Host-hd_login` names parked at `device`, and changes nothing: none, unknown or expired → `410 login-expired`; its app request no longer waiting (lapsed, cancelled, answered, forgotten by a restart, or of kind `code` while the switch is off) → `410 browser-sign-in-expired`. → `200 {"label","platform","platformName","kind","username","displayName","otherAddress","expiresAt"}`: the app's label and system (`platformName` its word, `macOS`), the return kind, the account and the name the provider gave, `otherAddress` the address the app asked from (present only when it is not this browser's address key), and `expiresAt` the earlier of the sign-in's and the request's. |
| `POST /api/web/login/device-confirm` `{"approve":bool,"code"?}` | No auth; the same conditions. In order: a body that does not decode strictly or has no `approve` → `400`; the sign-in `__Host-hd_login` names parked at `device` is spent, one use (none, unknown, expired or used → `410 login-expired`); its request must still wait for this login (`410 browser-sign-in-expired`; a kind `code` request while the switch is off is ended). `approve:false` ends the request → `200 {"approved":false}`. For yes: the login must still take a sign-in (`409 provider-not-ready`); the account must still sign in and the person still be bound to it (`403 no-access`, `"reason":"suspended"` or `"signed-off"`, or none); kind `code` never signs in an administrator (`403 no-access`, `"reason":"admin-needs-password"`); an account past its sign-in meter → `429 locked-out`; kind `code` without `code` → `400 invalid`; then, when the person's last membership answer is not a member's from the last 60 seconds, the login's directory is asked now: no answer → `503 provider-unavailable` ("Couldn't reach <label> to check your membership. Try again."), anyone but a member → `403 no-access` (`"reason":"not-a-member"`); a wrong code → `400 invalid`, the third ending the request (`410 browser-sign-in-expired`). → `200 {"approved":true}`, plus `"returnTo"` for a loopback or app return (the page navigates there, sending no referrer). The refusals a person can retry (no code, a wrong code, no answer from the directory) keep the sign-in and its cookie for another try; every other answer drops the cookie, and a refusal of the person leaves the app's request waiting until it lapses or the app cancels it. |

### SAML

A company login of kind `saml` signs people in through a SAML 2.0 identity provider
(`server/internal/login/saml`; `server/internal/api/loginkind_saml.go`, `loginacs.go`). HyperDrop is
the service provider: it sends an unsigned `AuthnRequest` by HTTP-Redirect and takes the answer by
HTTP-POST. Only sign-ins HyperDrop starts are taken: an answer the provider sends unasked (its
portal's app tile) names no start and lands on the sign-in page with `start-here`, which tells the
person to start there.

**The addresses**, each on the origin the redirect address is built on (`https://<domain>`):

- the entity id, `https://<domain>/login/{id}/metadata`, also where the service provider's metadata
  is served;
- the ACS, `https://<domain>/login/{id}/acs`, where the provider posts its answer;
- the start, `https://<domain>/login/{id}/start`, the sign-on address a provider's portal may open.

The callback `https://<domain>/login/{id}/callback` is the login's redirect address, recorded and
compared as every kind's is: a server whose domain changes owes the provider all three addresses
anew (the login answers `needsRedirect`, and only an administrator's own connect goes through, its
request naming the new entity id), as § Signing a browser in with a company login describes.

**The details.** A `saml` login's `POST /api/login-providers/{id}/credentials` and its paste (`POST
/api/web/login-setup/{token}`) take `label` (required, at most 60 characters on one line), exactly
one of `metadataUrl` (`https://` and a host, at most 2048 bytes, no user, fragment or space;
`http://` only on a development server) and `metadataXml` (the document, at most 2 MiB),
`emailAttribute` and `nameAttribute` (each at most 256 bytes on one line; empty reads the first of
the usual attributes present), `requiredClaim` with `requiredValue` (an attribute the answer must
carry with that value among its values; both or neither), and the credentials route `scimMatch`
(`externalId` or `userName`: the pushed attribute SCIM people are tied to sign-ins by). The paste
takes none: a paste naming `scimMatch`, even empty, → `400 invalid` ("A paste takes no scimMatch:
only an administrator sets how people are matched."), counted as a wrong guess on the paste page's
lockout, so whoever holds a paste link never moves what ties pushed people to sign-ins. An absent
`scimMatch` keeps the login's stored match: the waiting details' when some wait (a pending slot
that holds nothing or does not open holds none), else the live ones', and `externalId` on a login
with neither; the administrator's setup sends the one it shows. Neither route takes `samlProvider`
(an unknown field, `400`): the details saved or pasted carry the login's provider choice. A field of another kind (`clientId`, `clientSecret`, `rosterToken`, `tenants`, `issuer`,
`tenantId`, `domains`, `confirmPending`) → `400 invalid` naming it; the body is bounded at 4 MiB and
64 KiB. The metadata address is fetched through the login client (`https` only, at most 3 redirects,
5 s, 2 MiB; no answer → `503 provider-unavailable`). Metadata asking for signed requests,
HyperDrop's own metadata, an `http` sign-in address or one over 2048 bytes, a signing certificate
over 16 KiB of DER, and anything else the parser refuses → `400 invalid` with a sentence naming the
fault. A paste, whose sender is not signed in, is told less: an address that answers anything but
the document (any status other than `200` below `500`) → "The metadata address did not answer with
a document.", and the parser's sentence leaves out what it would quote of the document (an XML
syntax error, the root element's name, the certificate parser's error), as the daily read's does. A `scimMatch` other than the login's while it holds a
SCIM token → `409 conflict` ("Revoke the SCIM token before changing how people are matched."),
judged again in the write that stores the details, so a token minted while the metadata is read
refuses the save the same way. The details wait in the pending slot until the administrator's test
sign-in (`POST …/test`) proves them, as an OpenID Connect login's credentials do. The provider's
entity id is the login's `issuer` and its one tenant; a `saml` login has no client id or secret.

**The provider.** `PATCH /api/login-providers/{id}` `{"samlProvider"}` stores which provider a
`saml` login is set up with, `okta`, `entra`, `google` or `other`, with the SCIM match that choice
sets: `userName` for `okta` (Okta's SCIM pushes the NameID, the Okta username, as the `userName`)
and `externalId` for the others. The web setup sends it as the administrator answers "Which
provider?", before any paste link exists, so details a paste link brings, which name no match,
keep the match the choice set. On a login holding details, in use or waiting, it takes the
step-up (`currentPassword`, `totp`), after the refusals a request gets anyway (a value outside the
four or nothing to change → `400 invalid`, a changed match under a token → `409 conflict`); on a
login with none, the setup's first answer, it takes none. It changes no other setting; with the
audit log on it writes `login-setting` `samlProvider` and, when the match moves, `login-setting`
`scimMatch`. It may change at any time: the choice and its
match are written to the details in use and to those waiting alike (the waiting details are
sealed anew, so their `pending.id` changes and a test names the new one; a slot that does not open
is left as it is). A choice setting another match than the login's while it holds a SCIM token →
`409 conflict` ("Revoke the SCIM token before changing how people are matched."), judged again in
the write; one keeping the match is taken with a token too. The details saved or pasted afterwards
carry the choice into the pending slot and, once tested, into the details in use; the write that
stores them reads the choice, and the stored match when they name none, in its own transaction,
so a choice made while a paste's metadata is read is kept. A paste never changes it. A login with no choice stored (one
created without the web setup) answers none, and the web words it after the provider its sign-in
address names.

**The record.** A `saml` login's record adds, each left out when there is nothing to say:
`entityId`, `acsUrl` and `spMetadataUrl` (the entity id again), beside `startUrl` and
`redirectUrl`; `samlProvider` (above); `requiredClaim` and `requiredValue`; and `saml`, its identity provider:
`{"metadataUrl","ssoUrl","emailAttribute","nameAttribute","fetchedAt","failingSince","failure","certificates":[{"sha256","notAfter"}],"scimMatch"}`
(`metadataUrl` absent for a pasted document; times RFC 3339; `sha256` a signing certificate's
fingerprint in hex; `scimMatch` `externalId` or `userName`, always present). Its `pending` carries
the same `saml` for the details that wait.

**The daily read.** A login whose details were read from a metadata address reads it again through
the login client (the limits above) once its last good read (`fetchedAt`) is more than 24 hours old
and its last failed read more than an hour old; the server looks every hour. A read naming the
login's entity id, with a sign-in address the login client takes, replaces the certificates and the
sign-in address and clears any failure, so a provider's certificate rollover (its metadata listing
the old and the new certificate, then the new one alone) is followed with no administrator acting.
The same certificates in another order are no change. When it changes either, the login is built
anew, the server's log names the login, the new certificates' SHA-256 fingerprints and whether the
sign-in address changed (no certificate bytes, no address), and, with the audit log on, one
`login-setting` entry is written by the server (actor kind `system`, field `metadata`, `old` and
`new` each the certificates' SHA-256 fingerprints, comma-separated, then a space and the sign-in
address). Such a change also tells every administrator, once (the `loginTrustChanged` push, § Push
notifications, and `loginTrustNotices` in `GET /api/server/settings` for a week, which an admin's
`hyperdrop status` carries so a computer posts it), recorded in the same write as the new details;
only a change this read takes up is one, never what an administrator saved or tested. Any
failure (no answer, a document HyperDrop cannot sign in with, another entity id, a refused sign-in
address) keeps the last good certificates and sign-in address, so people go on signing in, and the
record answers `failingSince` (the first failure since the last good read) and `failure` (a sentence
the server composed, at most 240 bytes: the parser's sentence naming what is wrong with no text of
the document in it (an XML syntax error, the root element's name or the certificate parser's error,
which a save quotes, are left out), or "The metadata address now describes another identity
provider. The last good details are kept.", which names neither entity id); a good read drops
both. Details a test sign-in adopted after a read began stand as adopted. The read changes nothing
else: the attribute names, the required attribute and `scimMatch` stay. Metadata pasted as a
document is never read again.

| Call | Behavior |
|---|---|
| `GET /login/{id}/metadata` | No auth, on `<domain>` (the files origin redirects there). → `200`, `Content-Type: application/samlmetadata+xml`, `Cache-Control: no-cache`: an `EntityDescriptor` whose `entityID` is this address, with an `SPSSODescriptor` of `AuthnRequestsSigned="false"` and `WantAssertionsSigned="true"`, one HTTP-POST `AssertionConsumerService` at the ACS, no `KeyDescriptor` and no NameID format. Answered whether the login is on, verified or neither. An unknown login, a login of another kind, and a server that cannot host a login now (no domain, the web client not served) → `404`. |
| `POST /login/{id}/acs` | The provider's form post; it reads no cookie, sets none and writes no audit entry. `Cache-Control: no-store`. A request a browser marks as anything but a page being opened (`Sec-Fetch-Dest` present and not `document`) or a `same-origin` one → `400 bad-request`. Then, in order: the caller's address held back on its callback lockout; a login that is unknown or does not answer by HTTP-POST, judged before any of the body is read; a `Content-Type` other than `application/x-www-form-urlencoded`; a body over 256 KiB; a form without exactly one non-empty `SAMLResponse`, or with more than one `RelayState` (any other field is ignored, one whose name does not decode included; a value of the two that does not decode refuses the form); a `RelayState` naming no live start of this login (unknown, expired, parked at a step, or already used); the address that made the start held back on its callback lockout, or with every guess it has left held by posts in flight for its starts (judged only once the body is read, so a slow post holds nothing); and a start that has taken a post already (a start takes one post ever: the first post claims its start before its answer is checked, and a second post, at the same time or later, the same or another, is refused without a check, replaces nothing and keeps nothing, also after the first answer's minute is over); and a start its callback consumed while the post was on its way (the start is read again once the post has claimed it, and a start no longer live is not checked, the claim given up) → each `303` to `/app/sign-in?login=login-expired`. Before its start is looked up, a `RelayState` that is missing, empty or not of the shape a start's state has (26 characters, each `A`–`Z` or `2`–`7`), which is what a sign-in the provider started from its own app tile posts → `303` to `/app/sign-in?login=start-here`. None of these touches a cookie or counts a guess. Then the answer is checked at once, against the login's details as they are at that moment (for a test, the waiting details it started from), by every check below; nothing it says is used, logged or audited before it passes. An answer the check refuses keeps nothing, spends the start's one post and lands on the start's page (`/app/sign-in`; `/app/account` for a connect, `/app/admin/teams/logins` for a test) with the code the callback gives that refusal: a proof that does not hold → `login-mismatch`; the provider's refusal of the start → `cancelled`; a login that cannot take a sign-in now → `provider-not-ready` or `provider-unavailable`; a test whose waiting details changed since it started → `login-expired`. It sets no cookie. A proof that does not hold counts one wrong guess on the callback lockout of the address that made the start, as it did at the callback, never on the posting address: any page can make a visitor's browser post a form here, so forged answers to someone else's starts charge nothing to the visitor. An address whose starts take 10 forged proofs in an hour is blocked for 12 hours; a start made before the server restarted counts nothing, and no other refusal counts. The start stays stored until it expires, and keeps its place among its address's sign-ins in flight until then, even when its callback comes while its post is being checked, so the checks the starts of one address key can force are at most 10 every 10 minutes whatever the refusal. An answer that passes keeps only its checked result, never its bytes: the person's NameID, email and display name and the provider's entity id, at most 1,280 bytes. A result is charged to the address that made its start, never to the one posting it, and so is every entry the ACS keeps for a start (a claim, a result or a mark, 256 bytes each besides the result): what is kept for one address key's starts (an IPv6 address by its /64) takes at most 1 MiB, an IPv6 /48's 2 MiB and an IPv6 /32's 4 MiB, a start made before the server restarted being charged to one key shared by all such starts with an address key's share; a post past its start's address's share, or past 16 MiB kept in all → `303` to `/app/sign-in?login=error`, which the page words as a try again, nothing kept and the start open to a post again. Otherwise the result is kept in memory under its start for the hand-over to the callback, 60 s after its post or until the start expires if that comes first, and the browser is sent on: `303` to `/login/{id}/callback?state=<RelayState>`. A result whose 60 s pass gives its bytes back to its address's share and leaves a mark of its start, holding no result, until the start's callback comes or the start expires. Only a post makes an entry: the callback, once it has consumed its start, takes the start's entry out with the result and puts nothing there, so every entry belongs to a start that has had no callback, a start no post reached holds nothing, and starts sent to their callbacks with no post take no room from a real sign-in. No post for a start is checked after its callback, since the start is no longer live. An entry whose callback never comes goes when its start expires, swept by every claim and callback and by the server's housekeeping every five minutes. |

The callback (§ Signing a browser in with a company login) takes a `saml` login's answer only from
the ACS, never from its query: a `SAMLResponse` in the query is dropped for every kind, and for a
`saml` login the result the ACS checked for the start the sign-in cookie names is taken with the
start, once; none kept, or one checked against details the login no longer uses (details adopted
between the post and the callback) → `login-expired`, counting nothing. The answer is judged once, at the ACS: a signature,
audience, recipient, destination, issuer, time (60 s of skew either way) or `InResponseTo` that
does not hold → `login-mismatch` there, counted on the callback lockout of the address that made the start; the provider's refusal of this start (a
non-success status answering its request) → `cancelled` there; a person without the required
attribute value is kept, and the callback refuses them → `no-access`, `reason=not-a-member`. The
kept result goes on every way out of the callback that consumes its start, and 60 s after its post (its start's expiry, if
sooner); a callback after that, and a server restart, which forgets every kept result, land
`login-expired`. The 256 KiB form is what bounds an answer in practice: the judge
takes an answer that decodes to at most 192 KiB, which is 256 KiB of base64 before the form's own
encoding.

### SCIM provisioning

Contract 1.9. A company login's directory can push its people and groups to the server over
SCIM 2.0 (RFC 7643, RFC 7644) at `https://<domain>/scim/v2`, on the app origin only (on
`files.<domain>` a `GET` is `308` to the app origin and any other method `404`). Every route
takes the login's SCIM token, as `Authorization: Bearer <token>` (the scheme in any case) or the
bare `hdscim_` value; no HyperDrop token, web session or `X-HyperDrop-Client` header is read. The
server keeps the token's SHA-256 alone and compares it in constant time. In order: a
missing or wrong token (any value over 256 bytes being wrong) is `401` with `WWW-Authenticate: Bearer realm="scim"` and counts a guess
on its address key (`scim:`): 10 in an hour lock the address out for 12 hours, after which a
missing or wrong token from it is `401` uncounted, and the right token is still compared and
served, since a provider sends from addresses its other tenants share; a login is served 20
requests at once, refilled at 20 a second, and a request past them waits for the login's next
one, at most a second and at most 20 waiting at once, before its body is read: a provider that
sends one request at a time is paced at 20 a second and never refused, while a request that
would wait longer, or past those 20 waiting, is `429` at once with `Retry-After` in whole seconds,
rounded up, and one whose client goes away while it waits stops waiting once the server sees it
gone, which over HTTP/1.1 is only for a request with no body to read: one with a body waits out its
turn, at most the second, and then fails reading it, answered to no one; a body past
1 MiB is `413`. Every answer is `application/scim+json` with
`Cache-Control: no-store`, and every error is SCIM's error shape (`status`, `scimType`,
`detail`). An `{id}` not in the shape the server mints is `404` before any lookup;
one of another login is `404` from a lookup that reads this login's rows alone.

| Call | Behaviour |
|---|---|
| `GET /scim/v2/ServiceProviderConfig` | What the endpoint supports: `PATCH` and filters, no bulk, no sort, no change of password, no ETags. |
| `GET /scim/v2/ResourceTypes`, `GET /scim/v2/ResourceTypes/{name}` | The `User` and `Group` resource types. |
| `GET /scim/v2/Schemas`, `GET /scim/v2/Schemas/{name}` | The attributes the server reads of a `User` and a `Group`. |
| `GET /scim/v2/Users` | A `ListResponse`; `filter` (one `eq` on `userName`, `externalId` or `id`), `startIndex`, `count`. |
| `POST /scim/v2/Users` | Creates a person → `201` with `Location`; an existing `userName` or `externalId` → `409 uniqueness`; past the login's most users → `403` naming the bound. |
| `GET /scim/v2/Users/{id}` | The person, a deactivated one included. |
| `PUT /scim/v2/Users/{id}` | Replaces the attributes the body sends → `200` with the person. |
| `PATCH /scim/v2/Users/{id}` | `add`, `replace` and `remove` operations → `200` with the person. |
| `DELETE /scim/v2/Users/{id}` | → `204`. |
| `GET /scim/v2/Groups` | A `ListResponse`; `filter` (one `eq` on `displayName`, `externalId` or `id`), `startIndex`, `count`; `excludedAttributes=members` drops the members; each group's members are read and written one group at a time, so an answer holds at most one group's (100,000), and a read failing partway cuts the connection. |
| `POST /scim/v2/Groups` | Creates a group → `201` with `Location`; an existing `displayName` → `409 uniqueness`; past the login's most groups or a group's most members → `403` naming the bound. |
| `GET /scim/v2/Groups/{id}` | The group, `excludedAttributes=members` dropping the members. |
| `PUT /scim/v2/Groups/{id}` | Replaces the name and the members the body sends → `200` with the group. |
| `PATCH /scim/v2/Groups/{id}` | Renames it, adds and removes members → `200` with the group. A patch whose every operation adds members or removes named ones (a list of values, or `members[value eq "<id>"]`) writes only those members; a `replace` of `members`, a `remove` of every member and any other attribute rewrite the whole group. |
| `DELETE /scim/v2/Groups/{id}` | → `204`. |
| `GET /scim/v2/{path...}`, `POST /scim/v2/{path...}`, `PUT /scim/v2/{path...}`, `PATCH /scim/v2/{path...}`, `DELETE /scim/v2/{path...}` | `/Bulk` and `/Me` → `501`; any other path → `404`. |

What the pushed rows decide on the rest of the API:

- **While the login's directory is active, assignment is the only way in.** A sign-in through the
  login (the browser's, an app's through the browser, the code and choose steps that follow the
  callback, and a browser or computer the person's own phone approves) admits only a person whose
  pushed row is active and in good standing, read in the transaction that mints the session or
  token. Anyone else is `403 no-access` with `"reason":"not-picked"`. A phone's approval of an
  administrator's browser is the one exception, since an administrator keeps a password.
- **`autoCreate` stays off while the directory is active**: a `PATCH /api/login-providers/{id}`
  turning it on is `409 conflict` ("People come from <login>'s assignments while its directory is
  active.").
- **A group the directory pushed is managed by it.** Its `follows` carries `"managed":true`, which
  is omitted on every other group (its absence means a group is not managed). Renaming or deleting
  it, adding or removing a member, `PATCH` `follows` (to another user group or `null`) and
  `POST /api/groups/{id}/sync` are `409 not-allowed` ("Managed by <login>; change it there."). It
  stays managed while the directory is deactivated, its members frozen but for an account
  disconnected from the login meanwhile, which leaves it; revoking the token makes it an ordinary
  group until a later token's activation takes it back.
- **A link waits for the directory.** While the login holds a SCIM token, `POST
  /api/users/{name}/identities` naming a person the directory has not pushed is
  `409 provider-not-ready` ("<login> has not sent this person to the server."); the link goes
  through once it has.

**The token.** An administrator mints it (`POST /api/login-providers/{id}/scim-token`, *step-up*,
on an unlocked server) and enters it, with the endpoint's address, in the provider's provisioning
settings. It is shown once, in the mint's answer; the server keeps its SHA-256 alone, and no other
answer, audit entry or log line carries it, its hash or its prefix. A new mint replaces it at once and
lets go every address the lockout holds, so a provider given the new token is served at once while
the old one is `401`. Revoking it (`DELETE /api/login-providers/{id}/scim-token`, *step-up*, no
unlock code) or dropping the login's credentials ends it and takes the directory to `none`; the
pushed rows stay, and a later token finds them. In the same write every group the directory pushed
becomes an ordinary group: its members stay, `follows` is gone, and administrators edit it by hand
until a later token's directory, activated, takes it back (Activating).
A server holds one company login, so the endpoint compares the one stored hash.

**What a request does, by the directory's state.** With no token every request is `401`. From the
first token the directory is `connecting`: a request writes only the pushed rows, no account is
made, signed out or put in a group, and no audit entry is written, so the company can fill it and
an administrator read `directory.counts` and the people list before anything changes. While it is
`active`, each request's effect is written in the request's own transaction:

- **A person's id** is the attribute the login's `scimMatch` names (`externalId` for every kind that
  takes SCIM), usable when it is set, at most 256 bytes and holds no control character; a
  person without a usable id is `no-id` and is tied to no sign-in. The id is fixed at the person's
  first push with a usable one. A different id later puts them in `conflict`, the first kept, which
  signs out the account tied to the first id until an administrator resolves it; a push of the
  first id again clears it.
- **A person created active with a usable id** gets the account tied to that id at the login, or a
  new `user` account named from their display name (else their email or `userName`, a taken name
  given a number up to 20, then six random hex digits), with the login's default quota and default groups, tied to them, holding no
  password and no session. The login need not be on. An existing account is never matched by its
  name or email: only an administrator ties one to a person (`POST /api/users/{name}/identities`).
- **`active:false`, or a `DELETE`,** ends every sign-in the login made for the person's account in
  that request and takes it out of every pushed group; the account, its shares and its tie stay (a
  `DELETE` forgets the row alone). An administrator keeps their password and role and loses only the
  sign-ins made through the login. Nothing holds back many such requests at once.
- **`active:true` again** puts the person back in their pushed groups and lets them sign in; a person
  with no account then gets one.
- **A pushed group** gets a HyperDrop group of its name (a taken one given a number up to 20, "Sales 2", then six random hex digits),
  following it, whose members are the accounts of its active members with a usable id; a rename at
  the provider renames it, and a delete deletes it with its grants. The Everyone group is never one.

Bounds: per login 250,000 people and 20,000 groups, and 100,000 members in a group (`403`, its
`detail` naming the bound); a `userName` is unique per login in any case, an `externalId` per
login, and a group's `displayName` per login in any case (`409 uniqueness`, also for a provider's
retry of a create it timed out on). "In any case" is Unicode simple case folding of the NFC
spelling, so `Σ`, `σ` and `ς` are one letter while `ß` and `ss` stay apart; a filter on `userName`
or `displayName` compares the same way. A list's `startIndex` counts from 1 and one past the end answers
an empty page; `count` is 100 when absent and at most 200. A filter is one `eq` comparison, at most
1,024 bytes; any other is `400 invalidFilter`. The server keeps of a person their `userName`,
`externalId`, `displayName`, `name.givenName`, `name.familyName`, `name.formatted`, their primary
(else first) email with the type it was sent with, and `active`; it skips every other attribute,
schema and `PATCH` path, reads no `password`, and checks only `active`, the person's id attribute,
`userName` and `displayName` (`400 invalidValue`; a `userName`, or a group's `displayName`, made
only of white space, control or format characters and the fillers that render empty, U+115F,
U+1160, U+3164, U+FFA0 and U+2800, is refused too, while a person's `displayName` like that is
dropped as if not sent, so the rest of the request applies; an `externalId` that fails the check
on a login whose id attribute is `userName` is dropped as if not sent too, its stored value kept). An absent `active` never changes it; a
create without one is active. A `DELETE` of a person forgets the row and its group memberships; the
account and its tie to the person's id stay, so the person pushed again is let in under that
account.

**Activating.** The administrator reads `directory.counts` and `directory.signOutNames` on the
login's record, then sends `{"active":true,"signOut":n}` to `POST /api/login-providers/{id}/directory`
(*step-up*, on an unlocked server, with a token), `n` being the `signOut` they were shown: another
number now is `409 conflict` with the current one, so nobody is signed out unseen. It is refused
`409 provider-not-ready` with `reason` `test-first` until the login's credentials are verified,
`mapping` until the acting administrator is one of the people the directory pushed (active, with a
usable id, tied to their own account), and `match-first` until the directory's own match step is
passed (`PATCH /api/login-providers/{id}` `{"directoryMatchDone":true}`, accepted once the directory
has sent someone; the login's `matchDone`, which the setup records before any directory exists,
does not pass it). A create, replace or patch while the directory is not active that gives the directory
a person activating would make an account for (active, with a usable id, no account tied, not in
conflict) takes the step back in the same write while the server holds an account the step lists
(one of the Everyone group, no administrator, tied to no company login), and `directory.matchDone`
reads absent again. Then, in one transaction: every account tied at the login holding a sign-in the
login made, whose person the directory does not send active, with a usable id and not in conflict,
is signed out of those sign-ins (the account, its
shares and an administrator's password stay); every active person with a usable id is let in as a
push lets them in: the account tied to them is recorded a member, and one with none gets an account;
every pushed group gets its HyperDrop group and members: a group a revoke made ordinary is taken
back, managed again under the directory's name, unless an administrator deleted it or made it
follow a user group since, when the pushed group gets a new one; the directory becomes `active`,
so the sign-ins the login made stop ending on a schedule; and `autoCreate` turns off, since people
come from the directory's assignments. A group a revoke made ordinary whose pushed group the
directory deleted stays ordinary. `{"active":false}` takes the directory back to `connecting`
(*step-up*, no unlock code): nobody is signed out or made, the pushed groups stay managed, keep
their members and stop changing until it is activated again, and the sign-ins the login made end
on a schedule from then. The people the directory turned away can sign in again while the
identity provider still lets them: with no active directory, a sign-in admits whoever the provider
proves.

**Conflicts.** `GET /api/login-providers/{id}/scim-people?state=conflict` lists the people in
conflict; `POST /api/login-providers/{id}/scim-people/{scimId}/resolve` decides each (*step-up*):
`"samePerson":true` ties their account to the id the directory sends now (`sentId`), and `false`
unties that account from the login and takes the new id as a new person, who gets an account while
the directory is `active`. Neither is the safe default: Same person hands the account to whoever the
provider knows by `sentId`, so it is right only when that id is the same person's.

**What is recorded.** None of this sends a notice to the other administrators; the audit log, when
on, records it. A mint writes `scim-token-minted` and a revoke `scim-token-revoked` (dropping the
credentials of a login holding a token too), never the token. Activating writes, as the directory's
(actor kind `directory`, `via` `scim`, the administrator's address), one `member-left` per account it
signed out, one `member-returned` per account it let back in (one the directory signed out, sent
active again while it was not active), one `account-provisioned` per account it made and the
entries of the groups it changed,
then, as the administrator's, `login-setting` for `directory` and for `autoCreate`; deactivating,
revoking and dropping the credentials write `login-setting` `directory` when its state changes, and
passing the match step `login-setting` `directoryMatchDone`. A resolve writes `identity-linked` or `identity-unlinked`,
and `account-provisioned` for an account it made. Connecting an account to a pushed person while
the directory is `active`, or disconnecting one in any state (while it is not `active`, the account
leaves the groups a deactivation froze and joins none), writes the group entries of the pushed
groups it changed as the caller's, an administrator's test sign-in that binds their account writes them as
the administrator's after its `identity-linked`, and a sign-in that makes an account for a picked pushed
person writes them as the server's after its `account-provisioned`. While the directory is `active` the endpoint's own
requests write, as the directory's with the provider's address, `account-provisioned`, `member-left`,
`member-returned` (a person it signed out let in again under their account: reactivated, created
again after a `DELETE`, or out of a conflict) and the group entries (`group-created`, `group-renamed`, `group-deleted`,
`group-synced`).

### Two-factor authentication

An account may add a TOTP second factor (RFC 6238: SHA-1, 6 digits, 30-second steps, a 20-byte
secret). It is opt-in per account. A code is accepted one step either side of now, and never twice:
the newest accepted step is stored and a code at or below it is refused even when it is correct.
At sign-in, verification and its spend happen in the same transaction as the token it mints. A step-up spends the code before the action it authorizes, atomically, so a code is never accepted twice; an action that then fails has used its code. Recovery codes
are 10 codes of 10 characters over `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`, shown `XXXXX-XXXXX`; spaces,
dashes and case are ignored, and each is stored as a SHA-256 and works once. The TOTP secret is
stored sealed under the volume secret (see [`docs/security.md`](security.md#sealed-values)).

The factor is asked at sign-in and in every [step-up](#step-up). It also blocks signing in with an
invite (`403 invite-needs-code`).

| Call | Behaviour |
|---|---|
| `GET /api/me/totp` | *Compressed.* `{"enabled","pending","recoveryCodesLeft","confirmedAt"}` (`confirmedAt` omitted while off). `pending` means an enrolment was started and not confirmed; it reads as off everywhere. The secret is never answered here. |
| `POST /api/me/totp` `{"currentPassword"}` | Starts an enrolment → `200 {"secret","uri","issuer","account"}`, `uri` being the `otpauth://` URL a QR code carries. Needs the account's password (`403 step-up-required` without it, `401 wrong-password`). Enables nothing until confirmed; starting again replaces the pending secret. A confirmed factor → `409 totp-already-on`. |
| `POST /api/me/totp/confirm` `{"code"}` | Finishes the enrolment → `200 {"enabled":true,"recoveryCodes":[…10]}`, the only time the recovery codes are shown. No enrolment pending → `409 totp-not-pending`; a wrong or empty code → `401 totp-invalid`, counted on the step-up lockout. |
| `DELETE /api/me/totp` `{"currentPassword","code"}` | Turns the factor off → `200 {"enabled":false}`. Needs the password and a valid code. An account with no factor answers the same `200` without checking anything. An admin's factor, and any account's while `requireTwoFactor` is on, cannot be turned off this way: `409 two-factor-required`, answered before the password and code are checked so no code is spent; another admin's reset (`DELETE /api/users/{name}/totp`) or the server's `reset2fa` clears it. |
| `POST /api/me/totp/recovery` `{"currentPassword","code"}` | A fresh set of recovery codes, every old one invalidated → `200 {"recoveryCodes":[…10]}`. No factor → `409 totp-off`. |
| `POST /api/me/totp/replace` `{"currentPassword","code"}` | *Since 1.6.* Starts replacing the authenticator → `200 {"secret","uri","issuer","account"}`, as the enrolment start answers. Needs the password and a code of the factor being replaced, a recovery code included (`403 step-up-required`, `401 wrong-password`, `401 totp-required`, `401 totp-invalid`, all on the step-up lockout). The confirmed factor stays the account's until the confirm, so sign-in and every step-up still take the old secret and codes, and an account that must keep its factor replaces it without turning it off. Starting again replaces the pending secret. No factor → `409 totp-off`. |
| `POST /api/me/totp/replace/confirm` `{"code"}` | *Since 1.6.* Finishes the replace with a code of the new secret → `200 {"recoveryCodes":[…10]}`, the only time they are shown: the new secret becomes the factor and every old recovery code is invalidated, in one write. Nothing pending, or a replace started against a factor the account no longer has → `409 totp-not-pending`; a wrong or empty code → `401 totp-invalid`, counted on the step-up lockout. Turning the factor off, a reset and a new enrolment each cancel a pending replace. |
| `DELETE /api/users/{name}/totp` `{"currentPassword","totp"}` | Admin. Clears another account's factor → `200 {"username","enabled":false}`. Aimed at the caller → `403 totp-self-reset`: an administrator's own factor cannot be turned off by its owner at all (`two-factor-required` on `DELETE /api/me/totp`); another administrator clears it. Clearing any other account's factor, an administrator's or a user's, needs the caller's step-up. Unknown account → `404 user-not-found`. |

An operator who lost their only factor clears it on the box with `hyperdrop-server reset2fa
<account>` ([`docs/configuration.md`](configuration.md#operator-subcommands)).

### Step-up

The calls that would let a stolen token take over an account or the server ask for the caller's
own password again, and a code when the caller has a second factor: changing one's password,
starting, turning off or re-keying the second factor, creating or deleting any account, a
`sourceRoots` naming a folder the list does not yet grant, the admin-granting
account edits ([below](#accounts-admin)), `PUT /api/domain` with `adopt`, `PUT /api/connectivity`
and `POST /api/server/update`. Moving the address and flipping a switch (`PUT /api/domain`, `PUT /api/ddns`, `DELETE /api/ddns`, `PUT /api/server/web`, `PATCH /api/server/settings` and `POST /api/server/sharing-pause`) require it. The body carries `currentPassword` and `totp` (`code` on the
second-factor routes).

From contract 1.12 the administrator calls and the web elevation take **the code alone** from an
account with a second factor (a recovery code counts) and **the password alone** from one without;
a password that is sent is still checked. Changing one's password, turning the second factor off,
re-keying it, new recovery codes and connecting one's own company identity still ask both, and
starting an enrolment the password. A web session elevated within the last 10 minutes is asked
nothing more on an administrator call. A `403 step-up-required` carries `"stepUp"`: `code`,
`password` or `password-and-code`, what to ask. The answers are the same everywhere:

- nothing sent that the call takes → `403 step-up-required`;
- a wrong password → `401 wrong-password`;
- a missing code → `401 totp-required`; a wrong or replayed one → `401 totp-invalid`;
- locked out → `429 locked-out`.

### Lockouts and rate limits

Guessing is limited per **key**. An address key is the client's IP address, an IPv6 address
counting by its /64 (behind a listed proxy, the address the PROXY header names; see
`HYPERDROP_TRUSTED_PROXIES`). **10 wrong guesses within an hour block the key for 12 hours**
(a share password's address key blocks for 1 hour, doubling while it repeats, see
[Public routes](#the-routes));
every attempt while blocked, right or wrong, answers `429 locked-out` with `Retry-After` in
seconds. A key whose remaining guesses are all in flight answers the same `429` with
`Retry-After: 5`. A correct answer forgets only the guesses aimed at the same target (the same
account, or the same share). A new password for an account, its own change or an admin's reset,
ends the block of that account's second-factor codes at sign-in. The counters live in memory and a
restart clears them.

| What is guessed | Keys counted |
|---|---|
| A password at sign-in; an invite; a device-link secret or poll | the address |
| A phone sign-in request or its poll | nothing is counted (both secrets are 32 random bytes), but a locked-out address is refused, an address holds at most 3 live requests and an IPv6 /48 at most 32 |
| A password or a second-factor code at sign-in or at the web sign-in | the account's **lane**, read by `POST /api/auth/login` and `POST /api/web/session` alike; a web sign-in from a browser holding a valid `__Host-hd_known` cookie counts on that browser's lane instead |
| A second-factor code at sign-in | the address and the account |
| A step-up password or code; an enrolment's confirm code; a device-link approval's code | the address and the calling token |
| A share's password (`POST /unlock/{id}`, `?pw=`) | the address at that share, on a separate counter, for a first-party guess only (see [Public routes](#the-routes)), and the share's lane; a cross-site guess counts on the share's cross-site lane alone |
| A password or code at the web sign-in | the address and the code's account key as at sign-in, and the account's lane (or the kept browser's); a wait on the account's keys or lane says "for this account", one on the address "from your address" |
| A company login's callback that guessed: a sign-in state missing, unknown, expired or not this browser's, or a proof that does not hold | the address's **callback lockout**, a key apart from its password sign-in key: blocked, it refuses company sign-in from the address (`login-expired`, the provider never asked) and never its password sign-in. A refusal after the provider confirmed the person, an outage of the provider and a cancel count nowhere. |
| An authenticator code at a company login's code step (`POST /api/web/login/code`) | the address and the account's codes, as at the web sign-in |

**Lanes slow guessing from many addresses and never block.** A lane counts every failed sign-in on
it, a wrong password or a wrong second-factor code after the right password. After ten, it admits
one attempt per 30 seconds and answers every other attempt `429 locked-out` with `Retry-After` of
30 at most, before any password is compared; an hour without a failure resets it. There is a lane
per account name (case-folded, shared by the apps' sign-in and the web sign-in, and a name no account
has is counted alike), a lane per kept browser, and a lane per share. A success on an account's or
a share's lane keeps its count, because its failures are other people's guesses; a success on a
kept browser's lane resets it. A sign-in that checks no wrong password (one answered
`totp-required` because the code is missing, or one that never reached the compare) gives back the
slot it took, so an account with a second factor signs in with one slot, not two. An
administrator's password reset and the account's own password
change free the account's lane. Lanes live in a map of their own bounded at 65,536 entries, where
a new key replaces an entry with no attempt in flight, preferring the unthrottled one with the
fewest failures, so a flood of made-up names evicts unthrottled names first: only when every
sampled entry is throttled does one go, the one whose quiet hour ends soonest, and an entry with
an attempt in flight never goes. Each refusal's `Retry-After` is 30 seconds at most, but while
someone keeps guessing, a new browser or app signing in with a password alone may wait as long as
that lasts; a kept browser, phone sign-in, a linked device and an administrator's password reset
are not affected. A kept browser is one where a web sign-in chose "This is my
computer": it holds the `__Host-hd_known` cookie, which a sign-out leaves valid and a password
change or an administrator's reset of the password voids (see
[`security.md`](security.md#guessing-and-rate-limits)). Phone sign-in for the web and for computers
reads no lane, so an owner can always sign in with a phone already signed in.

Sign-in and step-up share the address counter, so ten wrong step-ups from one address also lock
that address out of sign-in.

An account's correct passwords, at sign-in and step-up, are limited to 60 per 10 minutes, then
`429 locked-out`. At most 2 password checks run at once; with more than 32 waiting, sign-in and step-up answer
`503` (no code) with `Retry-After: 2`. Share-password checks have their own 2 slots, at most 1 per
share owner, so one account's popular links cannot hold every slot.

**Share creation** is rate-limited per non-admin account: a bucket of 30 that refills at 300 an
hour; past it, `429 rate-limited` with `Retry-After`. Starting a new live share draws on the same
bucket. Uploads are not rate-limited: an account's quota bounds the bytes.

## Your account

| Call | Behaviour |
|---|---|
| `GET /api/me` | *Compressed.* The calling account (below). Never judged against the version window. |
| `GET /api/me/tokens` | *Compressed.* `{"tokens":[{"id","label","createdAt","lastUsedAt","current","clientVersion","clientPlatform","viaToken","method","approvedBy","kind","renewAt"}]}`, oldest first. Ids and labels only, never a token. `current` marks the calling token; `lastUsedAt` moves at most hourly; `clientVersion`/`clientPlatform` are what that token's `X-HyperDrop-Client` last named; `viaToken` is the id of the token that approved this one through a device link; `method` is `phone` for a computer a phone [signed in](#signing-a-computer-in-with-a-phone) and `provider` for an app a [company login signed in](#signing-an-app-in-with-a-company-login) or a web session a company login signed in, and `approvedBy` the approving device's label at the approval, kept after that device goes, or for an app a company login signed in by a typed code `a browser with a typed code`; `kind` is `web` for a browser's [web session](#web-sessions) and `agent` for an AI app's [connection](#an-agent-connection), a device token carrying none. `renewAt` is when the sign-in ends whatever its use, RFC 3339 in UTC: a sign-in a company login with no directory signed in ends on a schedule (an app's token 30 days after it was minted, a browser kept signed in 7 days after it signed in), and a computer, browser or phone such a sign-in approved ends no later than its approver; past it the token answers `401` like a signed-out one. Each is omitted when empty. |
| `DELETE /api/me/tokens/{id}` `?alsoLinked=<id>,<id>` | Signs one device of the account out → `204`, together with what it signed in, in one transaction. Following `viaToken` from the revoked token, transitively, every computer [signed in by phone](#signing-a-computer-in-with-a-phone) (`method:"phone"`), every web session and every AI app's connection (`kind:"agent"`) goes with it, even when a device signs itself out. A phone it [signed in](#signing-in-a-phone-from-a-signed-in-device) through a device link goes only when its id is listed in the optional `alsoLinked` (comma-separated ids, empty items ignored, read up to the account's device limit of items), and what that phone signed in is followed only then; a listed id the cascade does not reach is ignored, and `alsoLinked` is ignored when the caller revokes itself. Revoking the calling token is a sign-out. Another account's id → `404 not-found`. Revoking **another** token from a token younger than 24 hours → `403 device-too-new`, so a token stolen minutes ago cannot sign the owner's other devices out. |
| `PATCH /api/me/password` `{"password","currentPassword","totp","signOutOthers"}` | Changes the caller's password. Step-up required. The new password's length is checked before the step-up, so a refused one spends no code. `signOutOthers` absent or `true`: every token of the account is revoked, the calling one included, and the answer is `{"token","signedOutOthers":true}`, a fresh token for the calling device to store in place of its old one; it keeps the old token's label and age. From a [web session](#web-sessions) the answer is `{"signedOutOthers":true}` with no token, and the browser gets a new session of the same kind, label and sign-in time in a new cookie. `false`: every token survives and the answer is `{"signedOutOthers":false}`, with no token. Either way the change ends every device link not yet collected (shown, claimed or approved), and the phone's poll answers `404 device-link-invalid`. Any password change clears a pending invite. |
| `GET /api/local-addresses` | `{"addresses":["192.168.1.20:443",…]}`: the server's private, non-loopback IPv4 interface addresses joined with its HTTPS port, so a client on the same network can upload over the LAN. A client should treat each as a hint and use it only after a TLS handshake for the server's public name succeeds against it. Any signed-in account; `null` on a server with no domain or no such address. Not on the unauthenticated health route, so the LAN layout is not disclosed to strangers. |

Push registration (`GET`/`PUT`/`DELETE /api/me/push`) and `PUT /api/me/activity` are described in
[§ Push notifications](#push-notifications).

**The account object**, as `GET /api/me`, the users list and sign-in answer it:

| Field | Meaning |
|---|---|
| `username`, `role` | `role` is `admin` or `user`. |
| `createdAt` | When the account was created. |
| `usedBytes`, `shareCount` | What the account's shares hold now (stored bytes plus gallery tiles and posters; a linked share's bytes are not counted). |
| `quotaBytes` | The account's storage quota; omitted when unlimited. |
| `disabled` | `true` while an administrator has suspended the account. |
| `accountExpiresAt` | When the account stops working; omitted when it never does. |
| `noEmbed` | `true` when the account's files refuse to be embedded by other sites (see [§ Public routes](#the-access-gate)). |
| `sourceRoots` | The server folders the account may create linked shares from (see [§ Linked shares](#linked-shares)); omitted when none. |
| `twoFactorEnabled` | `true` when a second factor is confirmed. |
| `twoFactorRequired` | `true` while the account owes a second factor and is held to the setup routes; omitted otherwise. |
| `sharedWithMe` | How many shares Shared with me lists for the account, counted no further than 1,000; omitted when none. |
| `sharedWithMeCapped` | `true` when Shared with me lists more than the 1,000 `sharedWithMe` says; omitted otherwise, so its absence means the count is exact. |
| `peopleSharing` | `true` while the account sees someone to share with (an administrator sees every other account); omitted otherwise. |
| `sharingPaused` | Contract 1.9, every account: `true` while an administrator has paused [sharing with people](#sharing-with-people); omitted otherwise. |
| `latestClient` | `{"version","platform","lastUsedAt"}`: the newest client version any of the account's tokens reported; omitted when none has. |
| `signInOff` | `true` while an administrator has turned the account's sign-in off: it holds no device or session and cannot sign in, and its links keep serving. Omitted otherwise. |
| `passwordless` | `true` while the account has no password of its own: it signs in with a company login alone, or its sign-in is off. Omitted while it has a password; an administrator has one while its sign-in is on (turning it off takes the account's own password away, so an administrator whose sign-in is off reads `true`). |
| `displayName` | (contract 1.11): the account's real name, which only an administrator sets: the company login's when the account's earliest identity carries a non-empty one, else the administrator's; omitted when there is none. |
| `displayNameFixed` | (contract 1.11): `true` when a company login supplies a non-empty name, so a non-empty `displayName` on an edit is refused `409 display-name-fixed` and `""` clears the name an administrator stored; omitted otherwise. |
| `groups` | The admin account routes only: the ids of the groups the account belongs to; omitted when it holds none. |
| `identities` | The admin account routes (`GET /api/users`, `GET /api/users/{name}`, `PATCH /api/users/{name}`), and `GET /api/me` for the caller's own account: the company logins the account signs in with, earliest bound first, each `{"provider","kind","name","label","displayName","lastCheck","lastCheckAt"}`: the login's id and kind (`slack`), the kind's name (`Slack`), the login's own label (the workspace), the name the provider gives the person, and the provider's last answer about their membership (`member`, `guest`, `deactivated` or `not_in_tenant`; every word but `member` means the person left) with its time, the last three omitted until known. Omitted when the account has none. |

## Accounts (admin)

Every route here is admin-only. Shares are never managed through these routes except by deleting
an account: an administrator's `/api/shares` is their own, like everyone's.

| Call | Behaviour |
|---|---|
| `GET /api/users` | *Compressed.* `{"users":[<account>…]}`, sorted by username. |
| `GET /api/users?limit=&after=&q=` | *Compressed.* Contract 1.9. With any of the three parameters, one page of that list instead of all of it: `{"users":[<account>…],"nextCursor","total","summary":{"accounts","admins","withoutTwoFactor","waiting"}}`. The accounts come in the whole list's order, `limit` at most (100 by default, never more than 500). `after` is the `nextCursor` of the page before, an opaque string; `nextCursor` is omitted on the last page. `q` keeps the accounts whose username, the `displayName` of one of their `identities` or (contract 1.11) the name an administrator set contains it, ignoring case, `q` taken in Unicode NFC. `total` counts the accounts `q` matches on every page together; `summary` counts the whole server whatever the page: every account, the administrators, the accounts with no confirmed second factor that no company login vouches for (bound to one, `passwordless`, not an administrator), and the accounts whose newest client is too new for this server. An `after` that is no cursor, or a `q` over 64 characters → `400 invalid`. |
| `POST /api/users` | Creates an account. Body: `username`, `password`, `role`, `quotaBytes`, `noEmbed`, `disabled`, `accountExpiresAt`, `sourceRoots`, `groups`, `displayName`, `currentPassword`, `totp` (also accepted: `clearAccountExpiry`, `confirmRevoke`, which change nothing on a new account). → `201 {"user","password","inviteToken"}`. `role` is `admin` or `user` (absent: `user`; anything else `400 bad-role`). An empty `password` makes the server generate one, answered once as `password`; a chosen one is never echoed. `inviteToken` is the account's one-time invite (see `POST /api/auth/invite`). **`quotaBytes` is required for a `user`** (`400 quota-required`; send `0` for no limit deliberately); a negative quota is a `400`. `sourceRoots` is validated like a linked share's source (`400 bad-source`). Creating an `admin` needs the caller's step-up. Then `400 bad-name` or `409 user-exists`. Creating any account takes the caller's `currentPassword` and `totp` (`403 step-up-required` without them), after the name is checked. `"groups":["<group id>",…]` sets the account's groups to exactly these (on a create it replaces the default groups), recording the acting administrator as the one who added each membership; an id that is no group → `404 not-found`, a group that follows a company login's user group, joined or left by this edit → `409 not-allowed`. The admin account routes (`GET /api/users`, `GET /api/users/{name}`, the create and edit answers) carry `"groups":[ids]`, omitted when the account holds none. The create that takes the server from one account to two while who sees whom was never written writes `nobody` in its own transaction and answers `"askWhoSeesWhom":true` with `"whoSeesWhomAnswer":"<43 characters>"` (contract 1.9; both omitted on every other create, so a server is asked once): the client asks its administrator "Should people on this server see each other?", and Yes sends that answer to `POST /api/server/who-sees-whom/answer`; No, or no answer at all, leaves `nobody`. The answer is left out, the question kept, when the request named no token of the account or the answers outstanding are at their bound. |
| `GET /api/users/{name}` | The account object itself (not wrapped). Unknown → `404 user-not-found`, as on every `/api/users/{name}` route. |
| `PATCH /api/users/{name}` | Edits any subset of the fields above; absent fields are unchanged. `displayName` sets the account's name, taken in Unicode NFC with every white space character made one space, control and format characters removed and the ends trimmed (`""` clears it; at most 120 characters, else `400 bad-display-name`); for an account whose company login supplies a non-empty name, a non-empty one is refused whole with `409 display-name-fixed` and `""` clears the name an administrator stored, which the login's hides. `clearAccountExpiry:true` removes the expiry; `disabled` suspends and resumes. `"resetPassword":true` sets a generated password, answered once; a non-empty `"password"` sets that one (both together → `400`). Either signs out every device of the account and mints a fresh invite. `sourceRoots`: absent unchanged, `[]` cleared, a list replaces. → `200 {"user","password","inviteToken"}` (the last two only when a password was set). A `sourceRoots` naming a folder the list does not already grant takes the caller's step-up; a narrower list does not. `"signInOff":true` turns the account's sign-in off: every device and web session of it is signed out, its password and any unspent invite stop working, and its shares and links keep serving; `false` turns it back on, after which the account signs in with its company login or with a password set in the same edit or a later one; an administrator, whose password stopped working when its sign-in was turned off, is turned back on only by an edit that also sets a password (`{"signInOff":false,"password":…}` or `"resetPassword":true`), since an administrator always has a password of its own: `{"signInOff":false}` alone → `409 provider-bound`, answered before the step-up (a password for an account whose sign-in is off and stays off → `409 sign-in-off`; `signInOff:true` with a password → `400`). Changing it takes the caller's step-up; sending the state the account is already in asks nothing. Demoting an administrator bound to a company login (`"role":"user"`) drops its password in the same write, and a demotion that also sets a password → `409 provider-bound` while that login is on, since a bound account that is not an administrator signs in with the company login alone; promoting an account that has no password of its own without giving it one → `409 provider-bound`. `groups` is as `POST /api/users` describes it, refused before the step-up. |
| `DELETE /api/users/{name}` | Deletes the account **and every share it owns**, bytes included, and ends its running live shares → `204`. To keep its shares, give them to someone else first (`POST /api/shares/{id}/owner`). A share that survives the pass → `409 user-has-shares`. The grants the account added become its shares' owners', and the group members it added are recorded as added by no one, so an account made later under the same name inherits none of them. Takes the caller's step-up in an optional JSON body `{"currentPassword","totp"}` (`403 step-up-required` without it). |

Rules on those edits:

- **An administrator cannot lock themselves out.** Demoting, suspending, setting an expiry on or
  turning off the sign-in of one's own account, and deleting it, → `403 self-target`. Clearing one's own expiry and editing
  the other fields stay allowed.
- **The server keeps an administrator.** An edit or delete that would leave no active
  administrator able to sign in, or no such administrator whose access never expires, →
  `409 last-admin`, checked before anything is removed and before the step-up, and again in the
  write.
- **Granting an admin identity takes the caller's step-up:** creating an admin, promoting an
  account, setting or resetting the password of an admin (one's own included) and clearing another
  admin's second factor. A bearer token alone must not be able to mint an administrator whose
  password its holder chose, because an administrator can update the server's binary.
- **Narrowing what an account may share revokes its linked shares.** A `PATCH` whose
  `sourceRoots` or `role` would leave the account's existing linked sources uncovered →
  `409 revokes-shares` with `"shares":[{"id","name","source","files"}]`, and nothing changes;
  send it again with `"confirmRevoke":true` to apply it. The revoke is written onto each share in
  the same transaction; a later edit that covers the source again restores it, links unchanged.
  This `409` is answered before the step-up is checked, so the code is not spent. Only an edit
  carrying `sourceRoots` or `role` decides revokes.

**What an account's limits do:**

- **Quota** (`quotaBytes`): committed bytes, tiles, posters, staged uploads as declared, open
  publishes and other shares' reservations, plus the new upload, must fit; checked before staging
  and again when a file commits. An account holds one file per 4 KiB of quota, at least 1,000.
  Refusal: `507 quota`.
- **Suspension and expiry**: the account's sign-in and tokens answer `403 account-disabled`, and
  every public link of its shares answers `404`. Content stays on disk; resuming restores the
  links.
- **`noEmbed`**: see [§ The access gate](#the-access-gate).
- A `507 no-space` refusing a share's `reserveBytes` names real disk figures only to an
  administrator; a `user` gets a generic sentence, since a user can trigger it at will.

## Shares

A **share** is a set of files behind one link. Every `/api/shares…` route is owner-scoped for
every role, an administrator included: an account sees and changes its own shares, and the
shares people share with it as [§ Who may call a share route](#who-may-call-a-share-route)
describes; any other share id answers `404 not-found`, indistinguishable from one that does not
exist. A share view names its owner only to someone it is shared with.

A share's links are composed by the client from the server's domain:

- **View**: `https://<domain>/share/{id}`, minted once and never changed. What it opens is decided
  by the server each time it is visited ([§ What the View link opens](#what-the-view-link-opens)).
- **Download**: `https://<domain>/download/{id}/{slug}` for a share of one file;
  `https://<domain>/zip/{id}` for several, or `/zip/{id}?dir=<relpath>` for one folder of it.

A payload link naming `<domain>` costs its recipient one `308` to `files.<domain>`; that redirect
is part of the contract, so either spelling may be handed out.

### Who may call a share route

A share's owner may call every route on it (contract 1.9), and anyone the share
is shared with (a grant to them, or to a group they are in that someone else granted: a
group grant gives the person who made it nothing, so a person the owner narrowed cannot widen
their own switches again through a group they belong to) may call a route only with
the right it names:

| Right | Routes |
|---|---|
| View (every grant) | `GET /api/shares/{id}`, `…/text`, `…/poster`, `…/thumbs/{slug}`, `…/people`, `POST …/download-ticket`, `POST …/preview-ticket`, `POST …/open` |
| Share with others | `POST …/people`, `PATCH` and `DELETE …/people/{kind}/{name}` (a grant the caller added, unless they own the share) |
| Edit | `PUT` and `DELETE …/poster`, `PUT …/gallery`, `POST …/move` |
| Delete | `DELETE …/files/{relpath…}`, `DELETE …/folders/{relpath…}` |
| Add | `POST …/folders` |
| Add or Edit | `PUT …/preparing/{relpath…}`, `PUT …/thumbs/{slug}` and `POST …/thumbs` (replacing a tile the file already has takes Edit: the `PUT` answers `403 not-allowed`, the batch skips the entry), `GET …/uploads/{relpath…}`, `POST …/publishes`, `DELETE …/publishes/{pid}`, `POST …/publishes/{pid}/commit` |
| By path | `PUT …/files/{relpath…}` and each entry of `POST …/batch`, staged (`?publish=`) or not: Edit for a path holding a committed file, Add for a new or pending one, unless `?replaces=` names another path: a committed file there takes Edit alone for a new or pending path (the file count stays) and Edit and Delete over a path holding a file (one file leaves the share); a row still pending there (a declared slot, an upload in flight), whose slug passes to the upload, takes Edit and Delete; a name holding no row replaces nothing (the upload commits, then answers `400`), and the path alone decides. `?replaceAll=1` takes Edit and Delete. A publish's commit: Add for every new path, Edit for every replaced one, Delete for any delete |
| The owner alone | `PATCH` and `DELETE /api/shares/{id}`, `POST /api/shares/delete` and `/edit`, `…/duplicate`, the file links, `GET …/history` (which an administrator also reads, on any share) |

A share the caller may not view answers the `404 not-found` an unknown share answers: an
administrator holds nothing on another account's share without a grant, and a grant opens nothing
while sharing with people is paused, while its share has expired or while its owner's account is suspended or
expired; a Receive Inbox is never shared. A share the caller views without the right asked for
answers `403 not-allowed`, and in a bulk call that id's failure. A linked share gives a grantee
View alone. A path's right is decided again in the transaction that commits it, so a file landing
first never turns an Add into a replace, and a publish's commit missing one right is refused whole
with nothing applied. A publish is named (staged into, asked about, committed, aborted) by whoever
opened it and by the share's owner; anyone else gets `404 no-such-publish`. Each person holds at
most 8 open publishes they opened, on anyone's shares. Every quota, file-limit and disk check of a
grantee's write and every byte it stores or stages count against the share's owner, never the
grantee; a grantee's `507 quota` says only that the owner has no room, naming none of the owner's
numbers. The upload-status route shows a committed upload's `session` only to the share's owner
and to a caller who asked with that session. Each upload, edit and delete a grantee makes is added
to the share's history once it has happened (an upload, batch, publish or new folder as `upload`
with its path, or `N files` for several); the owner's own are not.

### The share view

Every route that answers a share (create, read, list, the change feed, edits, file and folder
changes) answers this object:

```json
{
  "id": "4Gt8sQx2Lm", "name": "Holiday", "folder": true,
  "createdAt": "2026-07-14T12:00:00Z", "modifiedAt": "2026-07-14T12:05:00Z",
  "expiresAt": "2026-07-21T12:00:00Z", "hasPassword": true, "hasPoster": true,
  "pending": [{"kind": "password", "applyAt": "2026-07-15T00:00:00Z", "clear": true}],
  "files": [
    {"path": "a.jpg", "size": 123, "slug": "7c1e…", "sha256": "…", "viewable": true,
     "addedAt": "2026-07-14T12:00:03Z", "committedAt": "2026-07-14T12:00:03Z"},
    {"path": "clip.mp4", "size": 456, "slug": "9a0b…", "viewable": true, "pending": true}
  ],
  "folders": ["empty folder"],
  "fileCount": 2, "totalSize": 579, "visitors": 12
}
```

Always present: `id`, `name` (`""` for a share created without one), `createdAt`, `files` (an
array, never `null`), `fileCount`, `totalSize`, and on the owner's own answers `visitors`. Every
other field is *omitted when empty*:

| Field | Meaning |
|---|---|
| `folder` | Display hint: the share was made from a folder. |
| `modifiedAt` | The last change to the share's files or properties (scheduled changes count when queued, cancelled or applied). Absent until the first change. Visits, pins, read marks, upload progress and previews do not move it. |
| `expiresAt` | When the share's links stop answering. |
| `hasPassword` | The share has a password. The hash never leaves the server. |
| `password` | The password itself: only on `GET /api/shares/{id}`, only for the owner, and only when the server holds a readable copy (see [below](#reading-one-share)). |
| `hasPoster` | A preview frame is stored (`GET /api/shares/{id}/poster`). |
| `entry`, `media`, `listing` | What the View link opens ([below](#what-the-view-link-opens)). |
| `text` | A text share ([below](#text-shares)). |
| `pinnedAt` | When the owner pinned the share; clients list pinned shares first, the newest pin on top. The server's own order ignores it. |
| `linksOff` | (contract 1.8): true while the owner has turned the share's links off; absent when on. |
| `copying` | (contract 1.8): true while a duplicate is still being filled; absent once it is complete. |
| `pending` | Scheduled changes: `{"kind":"password"|"expiry","applyAt","clear"}`, `clear:true` meaning the field will be removed. The values stay on the server. |
| `folders` | The share's explicit folder records (an empty folder is one); folders that a file's path implies are read off `files`. At most 1,000. |
| `filesTruncated` | `files` is a window onto the share (in a listing or the change feed); `fileCount` and `totalSize` still describe the whole share. |
| `receive`, `note`, `closed`, `maxBytes`, `maxFiles`, `notify`, `seenAt`, `incoming` | A Receive Inbox ([§ Receive Inboxes](#receive-inboxes)). |
| `source`, `sources`, `sourceMissing`, `linked` | A linked share ([§ Linked shares](#linked-shares)). |
| `owner`, `ownerName`, `rights` | (contract 1.9): on a share as someone it is shared with reads it, never on the owner's own answers: the owner's username, their name (the company login's, else, from contract 1.11, the one an administrator set; absent when they have none), and the switches the reader holds beyond View, `{"add","edit","delete","share"}`, all four always written. Such a read leaves out `hasPassword`, `password`, `pending`, `pinnedAt`, the inbox fields, `source`, `sources`, `sourceMissing`, `linked`, each file's `fileKey` and `visitors`. |
| `people` | (contract 1.9 on the owner's `GET /api/shares/{id}`, contract 1.11 on every other row): how many people and groups the share is shared with, every grant counted whether or not it reaches anyone now, a group one; on every row of the owner's listing, change feed and `GET /api/shares/{id}` and of the same three for someone the share is shared with (the same total), also while sharing with people is paused, and on the answers of an edit, a file or folder change and a publish commit; absent when none. A read that cannot count fails (`500`) rather than answer rows without it; the answer of a write that is stored already leaves it out instead, and the write's journal row brings the count through the change feed. |

`visitors` counts the distinct visitors who read the share ([§ Who visited](#who-visited)).
`totalSize` sums every file the share lists; on a truncated row it is the committed bytes plus the
linked bytes, without the declared sizes of pending files.

**A file**:

| Field | Meaning |
|---|---|
| `path` | The relpath inside the share, as the owner named it. |
| `size` | Bytes. For a pending file, the declared size. |
| `slug` | The file's public URL token (UUIDv4). Links carry the slug, never the file name. |
| `sha256` | Hex SHA-256 of the committed bytes. Absent on pending and linked entries. |
| `viewable` | Whether a browser renders the file inline: `image/*`, `video/*`, `audio/*`, `text/*`, `application/pdf`, `application/json`, `application/xml` and any `+xml` or `+json` type. Decided by the server from the type it resolved at commit (by extension, then by sniffing the first 512 bytes), so every client agrees. An extension that maps to an XML or JSON type counts only when the first 512 bytes are text (UTF-8 with no NUL byte, or UTF-16 after a byte order mark); binary content under such a name (a macOS `.pkg`, which some mime tables map to an `+xml` type) resolves to `application/octet-stream`. A linked entry's type comes from its name, and `/view` applies the same check to its bytes before serving it inline. It decides the disposition `/view` serves with, never whether a share has a View link. |
| `addedAt` | When the path first committed in this share (kept across replacements). |
| `committedAt` | When its current bytes committed; a replacement under the same slug moves it. For a linked entry, the file's modification time. |
| `pending` | Declared in the creation manifest, bytes not uploaded yet (not to be confused with the share's `pending` list). |
| `linked` | The entry comes from a linked source's walk: no upload, no quota, no delete. |
| `uploadedBy` | Inboxes only: groups the files one sender sent. |
| `hasThumb` | On the owner's view of a gallery: a gallery tile exists for this file and is not older than it. |

### Creating a share

`POST /api/shares` → `201` with the share view. Every field is optional; the body is at most
4 MiB (`413 body-too-large`).

| Field | Meaning |
|---|---|
| `name` | The title on the share's pages and the zip's file name. Trimmed; at most 120 characters, no `/`, no control character (`400` otherwise). Required for an inbox. |
| `folder` | Display hint. |
| `password` | Non-empty: every public route of the share asks for it. A chosen password under the accounts' rule on every route that sets one: 8 to 72 bytes (`400 password-too-short` / `password-too-long`; 72 is what bcrypt reads) and not one of the 10,000 most common (`400`, no `code`). A password already set is never measured, and an empty one on an edit removes it. Stored as a bcrypt hash, plus a sealed copy the owner can read back. |
| `expiresInSeconds` | Positive: the share expires that long from now (capped at a century). Zero, negative or absent: never. |
| `reserveBytes` | The total the client is about to upload. Checked against the owner's quota (`507 quota`) and then against free disk, so two uploads cannot both start into room for one (`507 no-space`); a refused share is not created. What is reserved is clamped to the account's half of the usable space, less what the account already holds, and is never refused for that. Each write into the share draws on the reservation when it is admitted; what the reservation cannot cover is admitted window by window like any other write. A reservation lives 15 minutes, restarted each time the share's uploads land 64 MiB of new bytes (a re-sent range counts nothing); one past that is released, and the upload goes on with each write admitted on its own. |
| `files` | `[{"path","size"}]`, the files the share will hold, at most 10,000 (`413 manifest-too-big`). Each becomes a pending entry with its slug minted now, so every link works before a byte is sent ([§ Early links](#early-links)). Each path is validated like an upload's and must be unique; sizes must not be negative (`400` otherwise, and nothing is created). A share that needs no per-file link before upload can skip it. |
| `entry`, `media`, `listing` | What the View link opens ([below](#what-the-view-link-opens)). |
| `text` | A text share ([below](#text-shares)). |
| `receive`, `note`, `maxBytes`, `maxFiles` | A Receive Inbox ([§ Receive Inboxes](#receive-inboxes)); `note` and the caps on any other share → `400`. |
| `source`, `sources` | A linked share ([§ Linked shares](#linked-shares)). |
| `linksOff` | (contract 1.8) `true`: the share is created with its links off. An inbox refuses it (`400`). |

A share created with no file and no upload activity is deleted by the housekeeping pass after an
hour (an inbox, a linked share and a share with a folder record excepted), so create one when you
are about to upload into it. Creating counts on the share-creation rate limit
([§ Lockouts and rate limits](#lockouts-and-rate-limits)).

### Listing shares

`GET /api/shares?limit=&after=&offset=&q=&kind=` → *compressed*
`{"shares":[<share>…],"total","offset","totalBytes","nextCursor"}`, newest first.

- `limit`: default 500, at most 2,000 (an invalid value is the default).
- `after`: page by handing back the previous page's `nextCursor`; the next page resumes after its
  last row, so a share created or deleted between pages neither repeats nor skips a row.
  `nextCursor` is present whenever a page is full. An unparseable cursor → `400`. `offset` still
  works, costs a skip per row, and is ignored when `after` is given.
- `q`: a case-insensitive substring filter on names; `total` then counts the matches.
  A `q` that is a link to a share or to one of its files (an `http` or `https` address, the scheme
  optional, whose path is `/share/<id>`, `/view/<id>/…`, `/download/<id>/…`, `/zip/<id>`,
  `/site/<id>/…`, `/receive/<id>`, `/f/<key>` or the web app's `/app/shares|shared|inboxes/<id>`;
  the host is not compared) answers that share alone when it is the caller's and of the listed
  kind, and no row otherwise.
- `kind`: absent lists ordinary shares only; `receive` lists Receive Inboxes only; anything else
  → `400`. `total` and `totalBytes` (committed bytes) cover the rows the filters select.
- **A page is bounded in files.** Each row carries at most 100 file entries (`filesTruncated`),
  and once 50,000 entries have accumulated on a page, later rows carry none. Re-read one share with
  `GET /api/shares/{id}` for every path.

### Reading one share

`GET /api/shares/{id}` → *compressed* share view, never windowed: this is how a client recovers the
paths a listing truncated. Someone the share is shared with reads it as the share view's
`owner` row describes. For the owner it adds `password` when the share has one and the server
holds a readable copy, with `Cache-Control: no-store`. The password is kept as a copy sealed under
the volume secret beside its bcrypt hash ([`docs/security.md`](security.md#sealed-values)); a copy
that no longer opens (the volume moved without its secret, or a different server version changed
the password) is left out while `hasPassword` stays true. The password never appears in a
listing, the change feed, an edit's answer or any public route.

### Watching for changes

| Call | Behaviour |
|---|---|
| `GET /api/shares/watch?since=<cursor>&progress=<cursor>` | Long poll. Without `since` → at once `{"cursor","changed":false,"progress"}`, with `uploads` while any of the account's inboxes has an upload in flight (upload progress, below). With `since` → as soon as any of the account's shares changed past it `{"cursor","changed":true}`, otherwise after 50 seconds `{"cursor","changed":false}`. An unparseable or stale cursor answers `changed:true` at once. With `shared=<cursor>` (the cursor of `GET /api/shared-with-me/changes`, empty for the feed's head) it also answers when that feed moved past it, carrying `shared`, the feed's cursor to send next, only then (or when asked with it empty). A wait that ends with nothing of the caller's in the feed, having looked past the cursor sent, carries `sharedSeen` instead, the cursor to send as `shared` next; it never means the feed moved. Loop with the returned cursor; re-read the list (or the change feed) on `changed`. At most 16 parked requests per account, and per server half the connections free memory pays for (at least 256; [the load guard](#the-load-guard)): past either, `429 too-many-watchers` with `Retry-After: 5`, and a client asks again after a wait. A write wakes only the parked requests of the accounts it concerns. |
| `GET /api/shares/changes?since=<cursor>&limit=N` | *Compressed.* The changes themselves: `{"changes":[{"share":<share>}|{"deleted":"<id>"}…],"cursor","more"}`, one entry per changed share, newest state only, rows windowed at 100 files. `limit` default 500, at most 2,000; `more:true` means call again with the returned cursor, which never skips an entry that did not fit. A missing, unparseable, pruned (the journal keeps 30 days) or unknown cursor → `{"reset":true,"cursor"}`: re-read the whole list, then follow from that cursor. |
| `GET /api/shares/files?ids=<id>,<id>…` | *Compressed.* **Lean file lists** for a client completing its copy of an account (contract 1.9): for up to 100 of the caller's shares, `{"shares":[{"id","files":[{"path","size","slug","viewable"}…]}],"rest":["<id>"…]}`, each share's whole file list with `fileKey`, `linked` and `pending` only where set, and without the hash, the dates, `uploadedBy` and `hasThumb`, which stay with `GET /api/shares/{id}`. One answer carries about 100,000 files or 8 MiB of them between its shares, whichever comes first: the share that crosses that is answered whole and the ids after it come back in `rest`, to be asked again. An id named twice is read once, and an id that names no share of the caller's is in neither list. 400 without `ids` or with more than 100. |

The cursor is opaque: compare it for equality only. The two routes share it, and it survives a
restart. It is the server-wide sequence of the change journal, so it advances on any account's
change: it shows how often the server's shares change, never what changed, whose, or which.
Inbox rows in the change feed carry `incoming` as it stood when the answer was built.

**Upload progress rides the watch.** A watch that sends `progress=<cursor>` (the `progress` the
last answer carried; a call without `since` always follows it) is also answered when the uploads
into the caller's OWN inboxes move, with `changed:false` and the journal cursor unchanged. Every
such answer carries `progress`, the cursor to send next, opaque like `cursor`. When it differs
from the one sent, the answer carries
`"uploads":[{"share":"<id>","incoming":[{"name","bytes","total","by"}]}]`: EVERY inbox of the
caller's with an upload in flight, each `incoming` in the inbox row's shape, so an inbox it does
not name has none (and the field is absent when none has). The progress cursor moves when a
name is claimed, when an upload ends, and while bytes arrive at most once a second per inbox.
None of it is written to the database or the journal. A progress cursor this server process did
not issue (one from before a restart, or an unparseable one) is answered at once. A call with a
`since` and no `progress` waits for the journal alone.

### Editing a share

`PATCH /api/shares/{id}` → `200` with the share view. Absent fields are unchanged; the body is at
most 1 MiB.

| Field | Meaning |
|---|---|
| `name` | Renames the share (rules as on create; `""` is a `400`, since a share has a name). |
| `password` | Sets or changes the password; `""` removes it. Any change revokes every access cookie and site grant issued before. |
| `expiresInSeconds` | Sets the expiry from now; `0` removes it. An expired share not yet swept can be rescued this way. |
| `applyInSeconds` | With a password or expiry change, schedules it that many seconds from now instead of applying it. The server applies it whether or not any client is online; a scheduled expiry counts from the apply time. One scheduled change per field: a new one replaces it, and an immediate change cancels it. |
| `cancelPending` | `"password"`, `"expiry"` or `"all"`: drops scheduled changes (first, before the rest of the request). |
| `entry`, `media`, `listing` | What the View link opens; applied at once, never scheduled. |
| `pinned` | `true` pins, `false` unpins. Re-pinning keeps the pin time. Not an edit: `modifiedAt` does not move. |
| `linksOff` | (contract 1.8) `true` turns the share's links off, `false` back on. Not an edit: `modifiedAt` does not move. |
| `closed`, `note`, `notify`, `seenAt` | Inboxes only ([§ Receive Inboxes](#receive-inboxes)). |
| `sources`, `linked` | Linked shares only ([§ Linked shares](#linked-shares)). |

Nothing to change → `400`. A negative number → `400`. An inbox takes no `entry`, `media`,
`listing`, expiry, schedule, pin or `linksOff` (`400`); the inbox fields on another share → `400`.

| Call | Behaviour |
|---|---|
| `DELETE /api/shares/{id}` | Deletes the share, rows first, then its bytes → `204`. |
| `POST /api/shares/delete` `{"ids":[…]}` | Deletes up to 1,000 shares → `200 {"deleted":[ids],"failed":[{"id","error","code"}]}` (both arrays always present). An id that is unknown, malformed or another account's fails alone with `not-found`. More than 1,000 → `413`; none → `400`. |
| `POST /api/shares/edit` `{"ids","password","expiresInSeconds","pinned","linksOff"}` | Applies one password, expiry, pin and/or `linksOff` change to up to 1,000 shares → `200 {"updated":[<share>…],"failed":[…]}`. Meanings as on `PATCH`; no other field is accepted. An inbox given an expiry, a pin or `linksOff` fails alone. One bcrypt covers every share; every share pinned by one request shares one pin time. |
| `POST /api/shares/{id}/duplicate` `{"name","linksOff"}` | (contract 1.8) Copies the share into a new one of the same owner → `201` with the new share, as create answers. Both fields are optional (an empty body is fine): `name` (rules as on create) defaults to `"<name> copy"`, `linksOff` to the original's state. The copy takes every committed file under the same path and a new slug, the folders, the password (the same one opens it), the expiry, what the View link opens, the scheduled changes, the linked sources with their filters, and the gallery records, tiles and poster re-keyed to the new slugs; never the direct file links, the visitors, the pin or the seen mark. The answer's files are pending: the server copies the bytes after answering (a clone where the filesystem makes one), and the copy is a share still uploading until the last file and tile land, so its public links show the waiting page. A copy that fails is deleted whole; one a restart interrupts is deleted at the next start. Until the copy is done, the original's files and the copy's are frozen: deleting the original, or deleting, moving, uploading or replacing a file of either, or opening a publish on either → `409 copy-in-progress` (a rename, password, expiry or links change still applies, and the copy itself can be deleted). An inbox or a live share → `409 duplicate-unsupported`; a share with a file still uploading or a publish open → `409 share-busy`; a linked source the owner's access no longer covers → `409 source-revoked` (or `403 source-forbidden`); past the owner's quota → `507 quota`; the disk → `507 no-space`; the server's copy line full → `503 busy` with `Retry-After`; the share-creation rate limit applies as to a create. |
| `GET /api/downloads?id=<id>&id=…` | How many reads of the named shares are streaming right now → `{"active":N}`, summed over up to 1,000 ids (`400 bad-request` for none or more). Counts `/view`, `/download` and `/zip` (live shares included) from the first byte to the end; a `/zip` counts from passing its gate, its line and waiting page included; other refusals, redirects and waiting pages are not reads, and neither is the owner's own bearer read. An id the account does not own counts 0. In memory: a warning before deleting something someone is pulling, never a lock. |

### What the View link opens

`/share/{id}` resolves to exactly one of four things:

- **the file itself**, for a share of one file (a `302` to `/view/{id}/{slug}`);
- **the file listing** (`listing:true`, or any share of several files with none of the others);
- **a page of the share** (`entry`: a relpath), which makes a folder of HTML a website (a `302` to
  `/site/{id}/<entry>`);
- **a gallery** (`media:true`) of the share's pictures and videos.

`listing`, `entry` and `media` are mutually exclusive, judged on the share a request would leave
(`400` when it would hold two), so `{"media":true,"entry":"","listing":false}` in one `PATCH`
turns a website into a gallery. The View URL never changes when the answer does. `?files=1` on
`/share/{id}` shows the listing whatever the share opens as.

**Galleries.** `media:false` is always accepted. `media:true` on an existing share is refused when
the share would not render as a gallery: `400 not-gallery-playable` when a file the gallery would
show is not one a browser plays (a HEIC photo or a `.mov`, judged by name as well as type),
`400 no-pictures` when no file is one, `400 share-incomplete` while files are still uploading. A
linked share is judged on its live walk. A share created with `media:true` and uploads is not
judged (its files are not there yet): the client uploads browser-playable files.

**Websites.** `entry` is not checked against the files when it is written, since at creation the
files are still pending; a value that names nothing falls back to the listing. A website stays on
the waiting page until every declared file has committed. `/site/{id}/{path}` answers for every
share whatever `entry` says (see [§ Public routes](#public-routes)).

### Text shares

`text:true` on create makes a **text share**: one text file the link opens as that file. A second
path, a file delete, a folder, a move and `entry`, `media`, `listing`, `sources` or `linked` →
`409 text-share`; a
manifest of more than one file, or `text` beside `receive`, `entry`, `media`, `listing` or a source
→ `400`. The one content change is a replacement (`?replaces=` or `?replaceAll=1`), so a link
already sent survives an edit. Name, password and expiry work as on any share.

`GET /api/shares/{id}/text` → `200 {"name","text"}`: the owner's text share's one file, `name` its
relative path and `text` its contents, for an editor that opens with the current words. It is JSON
(`Cache-Control: no-store`), never the file itself, so on the app origin the text stays data. Owner
only (another account's share, an administrator's included, `404 not-found`); a share that is not a
text share `409 not-text-share`; a text share with no file yet `404 not-found`; its file still
uploading `409 file-pending`; a file over 256 KiB, the apps' in-place edit limit,
`413 text-too-large`; bytes that are not UTF-8 `409 text-not-utf8`.

### Reading and searching files

**`GET /api/shares/{id}/content/{path...}`** (*since 1.18*) answers one part of a share's text
file as JSON, for a caller that cannot take whole files: `?offset=` in bytes (0; a negative one
counts from the end) and `?limit=` in bytes (32768, at most 524288, at least 16) → **200**
`{"path","size","mime","sha256"?,"offset","next"?,"encoding"?,"text","binary"?,"lossy"?}`, `no-store`. A part
never cuts a character, never includes a byte order mark and ends at a line's end when one falls in
its second half, so `offset` may be up to three bytes past the one asked and `next`, where the following part starts, is the only
address to go on from; it is absent at the end of the file. `sha256` is the stored file's, absent
for a linked entry. `encoding` is what the file's own bytes are in, `utf-8`, `utf-16le`, `utf-16be` (by its byte order
mark) or `windows-1251` (judged by how the bytes read, since nothing in such a file names it);
`text` is always UTF-8, and `offset`, `next` and `size` count the file's own bytes. A file in none
of them answers `binary:true` and an empty `text`; a few bytes that do not decode are replaced with
U+FFFD and answer `lossy:true`. View is enough,
an inbox is its owner's alone, and a linked entry reads like a stored one. No such file → **404**
`not-found`; still uploading → **409** `file-pending`; a number that is none → **400**.

**`GET /api/shares/{id}/content`** (*since 1.18*) answers how the share's files start:
`?files=` of them (10, at most 20) in path order, `?bytes=` of each (600, at most 4096), of one
folder with `?prefix=` → **200** `{"files":[<the part above>],"after"?,"remaining"?,"unread"?}`.
`after` is set while files remain, `remaining` of them, and goes on as `?after=`, sent back exactly
as answered (`%` and bytes that are not UTF-8 are `%XX` in it); `unread` names files of the page that could not be opened.

**`POST /api/shares/{id}/search`** `{"query","path"?,"prefix"?,"matchCase"?,"limit"?,"cursor"?}`
(*since 1.18*) answers where the share's text files hold `query`, 1 to 200 characters of literal
text, capital letters ignored unless `matchCase` → **200** `{"matches":[{"path","offset","line",
"text"}],"searched","skipped","partial"?,"counts"?:[{"path","count","minimum"?}],"moreIn"?,"cursor"?}`. `offset` is the match's first byte, which
`content` reads on from, `line` counts from 1 and `text` is the match with up to 160 bytes on each
side; matches wholly inside one excerpt are one place. `path` searches one file and `prefix` one folder.
Over several files at most 5 places of each are answered, and `moreIn` names the files that may
hold more. `counts` says how many matches each file holds, those sharing a place and those past the last place
included, for each matching file the answer read from its start: a file a `cursor` goes on in was counted
by the answer before, so the counts of a search and its cursors add up. `minimum` marks a count whose
file was not read to its end: counting stays within the bounds below, and over several files reads at
most 8 MiB of one past its last place. `limit` is 30, at most 100. `skipped` counts files that are not
text in one of the encodings above, still upload or cannot be opened; `partial`, absent when 0, counts
searched files with stretches that are not text, which are passed over, or that go back from
Windows-1251 to UTF-8, near which a match may be missed. One call reads at most about 64 MiB, for about 8 seconds; past either, or at `limit`,
`cursor` is set, and sending it back with the same body goes on from there. One search runs per
account and two per server; up to 16 more of an account wait for 20 seconds, and one past either →
**503** `busy` with `Retry-After`. The words travel in the
body, so no address or log line holds them. A bad `query` or `cursor` → **400**.

## Uploads

A file reaches a share through one of two routes: the **ranged PUT**, which is resumable and
takes a large file in parallel chunks, and the **batch**, one tar stream that commits many small
files in one request. Either can instead stage into an **atomic publish** (`?publish=<pid>`,
[below](#atomic-publishes)), which commits many files and deletions in one step. Both are the owner's and a grantee's by the path's right ([§ Who may call a share route](#who-may-call-a-share-route)); a share the caller may not view answers `404 not-found`. A file
committed at a path the share already holds replaces it and keeps its slug, so links already sent
keep working; a path the share has never held simply joins it.

A committed file's bytes are at `shares/<id>/files/<relpath>` on the data volume. An upload in
flight is staged at `shares/<id>/parts/<sha256(relpath)>.part`, never under `files/`, and only the
server composes that name: a client that could name the staging path could splice its bytes into
another upload's part, or land a part where a served file belongs.

### The ranged PUT

`PUT /api/shares/{id}/files/{path...}` with three headers, all required:

- **`Upload-Session: <token>`**: 6 to 64 characters of `[A-Za-z0-9._-]`, chosen by the client. A
  staged part belongs to the session that started it: a chunk under another session (or with
  another total) discards what is staged and starts again, so two writers to one path are
  last-writer-wins and never a splice. A client that derives the token from the file's identity
  (its path, size and modification time, say) resumes an interrupted upload after a restart.
- **`Upload-Total: <bytes>`**: the file's size.
- **`Upload-Range: <start>-<end>`**: the bytes this request carries, end exclusive, with
  `0 <= start < end <= total`. The one zero-length range is `0-0` with `Upload-Total: 0`, an empty
  file, which commits at once.

The body is exactly those bytes. Chunks of one file may arrive in any order, at the same time, and
overlapping: a retried chunk rewrites the same bytes. The server writes each chunk at its offset
in the staged part and records the range only after the bytes are synced, in a `.ranges` sidecar.
A body that ends early records what landed.

- A chunk that leaves gaps → `202 {"missing":[[start,end],…]}`.
- The chunk that fills the last gap makes the server hash the whole file and commit it (rename,
  then the row) → `201 {"path","size","slug","sha256","viewable"}`. A client should compare
  `size` and `sha256` with its own.
- A chunk of an upload the same session already committed answers that commit's `201`.

Optional query parameters:

- **`?replaces=<old relpath>`**: once this upload commits, it takes over the old entry's slug and
  the old entry is removed, so a link already sent keeps working with the new content, even under
  a new name. A share whose page (`entry`) was the old path opens the new one. An old path the
  share does not hold → `400`, answered after the upload itself has committed.
- **`?replaceAll=1`**: once this upload commits, it is the share's only file: every other entry,
  pending entry and folder record is removed. Exactly one removed file with the same base name
  donates its slug; failing that, a sole removed file does; otherwise the fresh slug stands. A
  share named after its single old file is renamed after the new one.
- Both together → `400`.

Refusals, in the order the server checks them:

| Status | Code | When |
|---|---|---|
| `404` | `not-found` | Unknown share, or another account's. |
| `400` | `path-taken` | The path would list on top of an entry a linked source serves ([§ Linked shares](#linked-shares)). |
| `400` | `path-too-deep` | A path an upload, batch entry, folder, move destination, manifest entry or publish file would create holds more than 128 segments. Files already stored deeper stay readable and deletable. |
| `409` | `text-share` | A second path in a text share. |
| `415` | | A `Content-Encoding` other than `zstd` or `identity`. |
| `400` | | A missing or malformed `Upload-Session`, `Upload-Total` or `Upload-Range`; a relpath that is not valid; a body longer than its range; a chunk that would leave the upload holding more than 4,096 separate ranges; a body for an empty file. |
| `400` | `bad-body` | A `zstd` body that arrived whole and does not decode ([§ Compressed uploads](#compressed-uploads)). |
| `408` | `body-incomplete` | The body stopped arriving: it stalled past the limits above, or its connection ended first. What landed is recorded; ask the status route and send the rest. |
| `507` | `quota` | The declared total would pass the owner's quota (checked before staging and again in the commit transaction). |
| `507` | `no-space` | The chunk would dip into the server's free-disk reserve, the disk filled while writing, or only 5% of the filesystem's inodes are left. |
| `409` | | The staged part changed under this chunk, the commit is between its rename and its row, or the part is gone. No code: ask the status route and send the missing ranges again. |

An uncoded `409`, a `5xx` and a dropped connection are worth retrying after asking the status
route; a `400`, `401`, `404`, `413`, `507` and a coded `409` are not.

### Where an upload stands

`GET /api/shares/{id}/uploads/{path...}?session=<token>` answers, for that session, in this order:

1. its own staged part: `{"offset":<bytes from 0 with no gap>,"complete":false,"total","missing":[[s,e],…]}`
   (an empty `missing` means every byte is staged and only the commit is left: send any range again
   to commit it);
2. its own commit: `{"offset":<size>,"complete":true,"size","slug","sha256","viewable","session"}`;
3. another session's staged part: `{"offset":0,"complete":false}` (another writer's progress is
   not this session's resume state);
4. anyone's commit: the shape of 2, with `session` naming the session that committed it to the
   share's owner only (anyone else the share is shared with reads no `session`);
5. otherwise `{"offset":0,"complete":false}`.

The resume loop: ask; if `complete` and `size` matches and `session` is yours, you are done; if
`complete` otherwise, send the whole file again; else send the `missing` ranges (the whole file
when none are named). A resumed upload must also check the local file is unchanged since its first
byte was sent: the protocol cannot see a same-size edit.

Staging nothing has written to for 3 hours (`HYPERDROP_ABANDONED_UPLOAD_TTL`) is removed with its
pending entry; if that leaves the share with nothing it is deleted, and the next chunk answers
`404 not-found`.

### Compressed uploads

The ranged PUT, the batch and `POST /api/shares/{id}/thumbs` accept `Content-Encoding: zstd`. The
server decompresses while it receives, and every number in the protocol stays in original bytes:
`Upload-Range`, `Upload-Total`, `missing`, `offset`, the committed `size` and `sha256`. Each request
body is its own complete zstd stream. A frame may declare a window of at most 16 MiB, and the server decodes at most eight streams at once: a ninth waits up to 20 seconds for a slot, then is `503 busy` with `Retry-After: 2`. A stream that
is not zstd, fails its checksum, declares too large a window or ends inside a frame although the
request body arrived whole → `400 bad-body`; any other encoding → `415`. Compression is a transport choice only: stored bytes, hashes and links never see it. A
client should skip it for content that is already compressed.

### Batch uploads

`POST /api/shares/{id}/batch` takes a tar stream (`Content-Type: application/x-tar` by convention;
the server reads the body as tar whatever it says), optionally `zstd`-encoded. Each regular entry
commits exactly as the ranged PUT would (hash, slug, quota check), in stream order. Directory
entries are skipped; any other kind of entry (a symlink included) → `400`. Caps: 2,000 files and
512 MiB per request, and 8,000 tar headers of any kind (`413` past one).

Every answer is `{"files":[<file>…],"committed":N}` listing what committed. When an entry fails,
processing stops there: the answer adds `"error"` (prefixed with the entry's name) and `"code"`
where one applies (the ranged PUT's codes), and its status is that refusal's (`400`, `408`, `409`,
`413`, `507`); a stream that ends early is `408 body-incomplete` when the body stopped arriving and
`400 bad-body` when it arrived whole. The committed prefix is always reported, so a retry sends only the rest. A batch is not
resumable: use it for small files and the ranged PUT for large ones.

### Atomic publishes

A publish pushes a new version of a share all at once: the files are uploaded into it first,
invisibly, and one commit then makes every one of them live and deletes the files it names in the
same step. Each file a visitor is served comes entirely from before the commit or entirely from
after it. The listing, `fileCount`, the site, the waiting page and the change feed never see a staged file, and a share
that opens as a page keeps serving it while the new files upload. Owner only, by bearer token; a
web session is refused.

| Route | Body | Answer |
|---|---|---|
| `POST /api/shares/{id}/publishes` | `{}` or none | `201 {"publish":"<pid>"}` |
| `PUT /api/shares/{id}/files/{path...}?publish=<pid>` | the ranged PUT, same headers | `202 {"missing":…}` until the last range lands, then `201 {"path","size","sha256","staged":true}` |
| `POST /api/shares/{id}/batch?publish=<pid>` | the batch's tar stream | the batch answer, each file `{"path","size","sha256","staged":true}` |
| `GET /api/shares/{id}/uploads/{path...}?session=<token>&publish=<pid>` | none | where the upload stands inside the publish (below) |
| `POST /api/shares/{id}/publishes/{pid}/commit` | `{"files":[relpath…],"delete":[relpath…],"base":{relpath:sha256…}}` | `200` with the share as `GET /api/shares/{id}` answers it, plus `"published":{"files":N,"deleted":N}` |
| `DELETE /api/shares/{id}/publishes/{pid}` | none | `204`; everything staged is removed |

- The publish id is 22 base58 characters, minted by the server. Each person holds at most 8 open
  publishes they opened, on anyone's shares. A Receive Inbox and a text share take none.
- A staged upload is the ranged PUT or a batch entry under the relpath the client sends; it
  declares no entry, mints no slug and commits nothing. Admission is an upload's, with what the
  owner's open publishes hold counted against the quota beside the committed files (each staged
  file whole, at the size its upload declared, until its publish is committed, aborted or
  removed); the quota is checked per chunk as advice and again, against the commit's net change,
  in the commit. A publish stages at most 20,000 different paths. A publish is removed after 3
  hours with nothing written to it, or 24 hours after it opened, unless its commit is still
  being finished. A
  `?replaces=` or `?replaceAll=1` on a staged upload → `400`. A name a linked source already
  lists → `400 path-taken` at staging, before any byte is sent.
- The status route inside a publish answers a finished staged upload as
  `{"offset":<size>,"complete":true,"size","sha256","staged":true}` whichever session sent it
  (compare `sha256` with your own), this session's upload still arriving as
  `{"offset","complete":false,"total","missing"}`, and anything else `{"offset":0,"complete":false}`.
- `files` names every staged path the commit makes live, at most 20,000; a staged path it does
  not name is dropped with the publish. `delete` names stored files to remove in the same step, at
  most 20,000. `base` is optional per path: the `sha256` the client saw for a path it replaces or
  deletes, or `""` for a path it expects to be new, so a file another device put at the exact path
  meanwhile is a `publish-conflict` rather than overwritten (on a server that folds case, a file
  the path reaches only by its case is replaced). A replaced file keeps its slug and its links; a new file gets a slug at the commit; a
  deleted file's links answer `404` from the commit on. The share changes once and its watchers
  wake once.
- A refused commit changes nothing and leaves the publish open, so the client can fix what was
  refused and commit again, or abort.
- Two requests can still straddle a commit (a page fetched before it, a picture after). A stored
  share's zip stream ends when it reaches a file the commit replaced or removed, and a linked share's
  entries carry the side they opened on. One file's response is never mixed.

Refusals:

| Status | Code | When |
|---|---|---|
| `404` | `not-found` | Unknown share, or another account's. |
| `404` | `no-such-publish` | The publish is not open on this share: committed, aborted, removed after 3 hours with nothing written to it or 24 hours after it opened, never opened, or the share is an inbox; or the caller neither opened it nor owns the share. Every route that names a publish. |
| `409` | `publish-inbox` | `POST …/publishes` on a Receive Inbox: what it holds is what strangers sent. |
| `409` | `text-share` | A publish on a text share. |
| `409` | `publish-limit` | `POST …/publishes` while the caller already has 8 open that they opened, or a staged upload of a new path into a publish already holding 20,000. |
| `409` | `publish-incomplete` | A path in `files` has no finished staged upload; the answer lists them under `missing`. |
| `409` | `publish-conflict` | A `base` hash no longer matches the stored file, or a path in `delete` is not a stored file of the share (gone, still uploading, or a linked entry); the answer lists the paths under `conflicts`. |
| `400` | `path-taken` | A path to publish collides with a linked entry, a folder record, another stored file's folder, or another path of the same commit on a volume that folds case. |
| `507` | `quota` | The commit's net bytes (new, less the bytes of the files it replaces and deletes) would pass the owner's quota, or a staged upload would, counted with everything the owner's open publishes hold. |
| `409` | `conflict` | The commit's rows are written but moving its files into place failed; the server finishes it within minutes (its housekeeping pass), or when it restarts. No staged upload into that publish, commit or abort of it runs meanwhile, and a `POST …/move` whose `from` or `to` is at, above or beneath a path the commit names is refused the same way. |
| `413` | | More than 20,000 paths in `files` or in `delete`. |
| `400` | | No path at all, a path that is not a clean relative path, a path named twice (in `base` too, where two Unicode spellings of one path count as one), or a `base` naming more paths than `files` and `delete` together. |

### Early links

`POST /api/shares` may declare the files a share will hold before any byte is sent (`files`, see
[§ Creating a share](#creating-a-share)). Each declared file becomes a **pending** entry with its
slug already minted, so every link of the share is valid at once. Until the bytes arrive:

- `/view` or `/download` of a pending file serves a small **waiting page** that polls
  `GET /share/{id}/status`, shows the upload's progress, and reloads into the file the moment it
  commits.
- `/share/{id}` and `/zip/{id}` serve the waiting page for the whole share while any file is
  pending, so a visitor never sees a half-uploaded folder or website.
- A request with `Range` gets `503` in place of the waiting page, since a browser resuming a
  download would save a `200` page as the file.
- A pending file's `size` is the declared one, it has no `sha256`, and its `viewable` is judged by
  its name alone.

When the upload commits, the entry keeps its slug and loses `pending`. A file that arrives under
another name than it was declared with commits with `?replaces=<declared path>` and takes over the
declared entry's slug.

`PUT /api/shares/{id}/preparing/{path...}` `{"fraction":0.75,"stage":"encoding"}` lets the sender
report that a pending file's bytes are still being made (a video still being re-encoded):
`fraction` from 0 to 1, `stage` `encoding` or `remuxing`, body at most 1 KiB → `204`. A path that is
not a pending entry → `404 not-found`. Reports live in memory only. The status route shows a report
under 5 minutes old, and the empty-share sweep treats a report from the last hour as a sign the
share is alive.

`GET /share/{id}/status?slug=<slug>` is public, gated by the share's access cookie only (no
`?pw=`, no password form: a protected share without a valid cookie gets a bare `401` JSON), and
answers on both origins so the waiting page can poll it from either:

```json
{"complete":false,"uploadedBytes":1048576,"totalBytes":8388608,
 "counts":{"total":3,"completed":1,"pending":2},"preparing":0,
 "files":[{"slug":"…","path":"a.mp4","size":4194304,"bytes":1048576,"complete":false,
           "preparing":{"stage":"encoding","fraction":0.5}}],
 "truncated":true,"file":{…}}
```

`files` carries at most 500 entries (`truncated:true` past that). A pending file's `bytes` (staged
bytes, counting chunks still arriving) is measured only when the share has 64 files or fewer or the
file is the one `?slug=` names, so on a larger share `0` means "not measured". `?slug=` repeats
that file's entry as `file`. A linked share whose source cannot be read answers
`{"unavailable":true}`. `Cache-Control: no-store`. Unknown, expired and inbox shares → `404`.

### Upload speed probe

`POST /api/speedtest` takes a raw body of any type, counts it and throws it away →
`200 {"bytes","seconds"}`. Any signed-in account; no quota is charged. At most 64 MiB
(`413 body-too-large` past it) and 30 seconds: a body still arriving then is answered with what
arrived and the connection is closed. One probe at a time per server (`429 speedtest-busy`). The
rate that matters is the client's own measurement, which includes bytes still in flight.

## Files and folders in a share

Each of these answers `200` with the updated share view (`404 not-found` for an unknown share or
another account's). Paths are validated like an upload's (`400` otherwise).

| Call | Behaviour |
|---|---|
| `DELETE /api/shares/{id}/files/{path...}` | Removes one file: its row, its bytes and its gallery tile. Its slug dies with it (its links answer `404`); the share and its other links keep working. When it was the share's `entry`, the link falls back to the listing. A pending entry's staged bytes go with it. Unknown path → `404 not-found`, naming the file; a text share → `409 text-share`; a linked entry → `409 share-linked`. |
| `POST /api/shares/{id}/move` `{"from","to"}` | Moves one stored file, or every stored entry under a folder, replacing `from` with `to`. Every moved entry keeps its slug, hash, dates and type, so links already sent keep working; `/site` addresses follow the path. The `entry` page and folder records under `from` move with it. `to` equal to `from` or under it → `400 into-itself`; nothing stored at or under `from` → `404 not-found`; a linked entry under `from` → `409 share-linked`; a moved file still uploading → `409 share-incomplete`; a destination that exists (stored, a folder record, or listed by a source) or sits under a file → `400 path-taken` (folders are never merged); an inbox → `409 receive`; a text share → `409 text-share`; a path at, above or beneath one that a publish's remaining commit journal names → `409 conflict`. |
| `POST /api/shares/{id}/folders` `{"path"}` | Records one explicit folder, which lists (and stays) even when empty. Parents are not recorded; a folder a file's path passes through is never a record. A file at the path, a path under a file, or a folder that already exists → `400 path-taken`; a name a linked source lists → `400 path-taken`; 1,000 records already → `400 too-many-folders`; an inbox → `409 receive`; a text share → `409 text-share`. |
| `DELETE /api/shares/{id}/folders/{path...}` | Removes the folder records at the path and under it. A stored file at or under it → `409 not-empty` (delete the files first); no record → `404 not-found`; an inbox → `409 receive`; a text share → `409 text-share`. |

A zip holds files only, so an empty folder is not in it.

### Direct links to one file

A file's direct link is a server-minted key that names one file of one share. These two routes
(contract 1.4) answer `404 not-found` for an unknown share, another account's or a Live Share's.

| Call | Behaviour |
|---|---|
| `POST /api/shares/{id}/file-links` `{"slugs":["…"]}` | Answers `200 {"links":[{"slug","fileKey"}]}` in the request's order: the file's existing key, or a new one, for each slug the share holds (stored, still uploading, or a linked entry the share lists). A slug the share does not hold is left out. One to 1,000 slugs, each a file slug; otherwise `400`. An unknown body field → `400`. A Receive Inbox → `409` `file-link-inbox`. |
| `DELETE /api/shares/{id}/file-links/{slug}` | Deletes the file's key and answers `204`, whether or not it had one. The share and the file are untouched. |

The key follows the slug, so a replace, a move and a rename keep the link working. The owner's
file entries (`GET /api/shares/{id}` and the rows of `GET /api/shares`) carry `fileKey` on each
file that has a key, and never on a Receive Inbox's entries. Public pages never carry one.

## Previews and gallery records

The server never decodes a picture or a video frame to make a preview. What a gallery or a link
preview shows beyond names and sizes is uploaded by the owner's client: a **poster** (one frame for
the whole share), **gallery tiles** (one small JPEG per file) and **gallery records** (each file's
pixel size, duration and capture time). None of them is a file entry: they take no slug, no
listing row and no zip entry, and none moves `modifiedAt`. Tiles and posters spend the owner's
quota (`507 quota`; a batch skips that entry). A gallery with none of
them renders from the full-size files as square tiles in name order.

| Call | Behaviour |
|---|---|
| `PUT /api/shares/{id}/poster` | Stores the share's poster: a raw JPEG body, at most 4 MiB → `204`. Empty or larger → `413` (no code); a body that does not decode as a JPEG → `400`, since the public card route serves it as `image/jpeg`. Stored while the share holds one entry, the poster records that entry, and the public card stops showing it once the entry is deleted or hidden. |
| `DELETE /api/shares/{id}/poster` | Removes the poster → `204` whether or not one was stored; a share the caller may not view → `404`. The public card then answers `404` and `og:image` falls back to the brand or generic tile. |
| `GET /api/shares/{id}/poster` | The poster as `image/jpeg` (`Cache-Control: private, max-age=3600`), for the thumbnails of anyone who views the share, protected shares included. None → `404 not-found`. |
| `PUT /api/shares/{id}/thumbs/{slug}` | Stores one file's gallery tile: a raw JPEG, at most max(the file's size, 64 KiB) and within 512 KiB (`413 thumb-too-large`), admitted against the disk reserve like any write → `204`. A slug the share does not hold → `404 not-found`; a body that is not a JPEG → `400`. |
| `POST /api/shares/{id}/thumbs` | Many tiles in one request: a tar of `<slug>.jpg` entries (`zstd` accepted), at most 2,000 entries and 256 MiB. An entry over 512 KiB, naming a slug the share does not hold, or not a JPEG is skipped → `200 {"stored":N,"skipped":[names]}`. Past a cap → `413` and a broken stream → `400`, both of the same shape, `stored` counting the tiles already written. |
| `GET /api/shares/{id}/thumbs/{slug}` | One tile as `image/jpeg`, for anyone who views the share, protected shares included. No tile → `404 not-found`. |
| `PUT /api/shares/{id}/gallery` `{"items":[{"slug","w","h","durationMs","takenAt"}]}` | Records gallery metadata, merged by slug: a slug the request names takes the request's values whole, every other row stays. A width or height outside 1-131,072 or a duration outside 1 ms-24 h is stored as unknown. Items naming a slug the share does not hold are dropped → `200 {"items":N,"dropped":M}`. At most 4 MiB (`413 body-too-large`). A row goes when its file leaves the share. |
| `POST /api/shares/{id}/open` | Contract 1.9, a web session only (`400 web-session-only` for a bearer), View: the web client's way into a share it views → `200 {"url"}`, `Cache-Control: no-store`. A share with a password the request holds no access cookie for, or whose links are off, gets the page origin's [grant cookie](#the-access-gate) for the calling session, and `url` is `GET /access/{id}` on `files.<domain>` with a grant hop token and `next=/share/{id}` (`/share/{id}` without a domain); any other share gets `/share/{id}` and no cookie. A share the caller does not view, an unknown share, a Receive Inbox or an expired share → `404 not-found` |
| `POST /api/shares/{id}/download-ticket` `{"slug"}` | A single-use URL for one file of a share the caller views (its owner, or anyone it is shared with), for a client whose credential does not reach the files origin (the web client's session cookie) → `200 {"url"}`: `https://files.<domain>/download/<id>/<slug>?t=<ticket>` (the request's own origin when the server has no split origins). The ticket is 32 random bytes kept in memory only, valid 2 minutes, spent by its first use, and bound to the account, the share, the slug and the token that asked for it (the web session or the device token): it is honoured only while that token is still signed in (a web session inside its limits and while the web client is on) and its account still views the share, so a sign-out, a revoke, a password change, the switch or losing the share leaves an unspent ticket dead. At most 64 live tickets an account and 4,096 a server, past either `429 too-many-tickets` with `Retry-After: 5`. `/download` honours it exactly where it honours a signed-in bearer (a password-protected share and one whose links are off included, and an inbox's files for the owner's ticket alone); every other route ignores `t`. Only the owner's ticket goes uncounted as a download. Another account's share (an admin's too), an unknown share or a slug the share does not hold → `404 not-found`; a file still uploading → `409 file-pending`. A HEAD with the ticket honours it without spending it. |
| `POST /api/shares/{id}/preview-ticket` `{"slug","page"}` | Contract 1.15. A web session only (a device token → **400** `web-session-only`; it reads `/download`). An address to show ONE file of a share the caller views, links off, a password and an owner's Receive Inbox included → **200** `{"url"}`: `https://files.<domain>/preview/<ticket>/<path>` (the path alone, `/preview/…`, with no split). Read any number of times, in ranges, until 30 minutes pass without a read or 12 hours in all. `page: true` asks for an HTML file run as a page with its share's files beside it, valid 10 minutes; refused for another type and for an inbox → **400** `not-a-page`. An account holds 32 (a new one puts out the one read longest ago) and the server 4,096 → **429** `too-many-tickets`. A share the caller does not view, a Live Share, an expired one or an unknown slug → **404** `not-found`; a file still uploading → **409** `file-pending`. |
| `GET /preview/{ticket}/{path...}` | The file a preview ticket opens, on the files origin, with ranges and no credential. Each read asks again whether the session that made the ticket is live, the web client on and the share still its account's to view. Pictures, video, audio and PDF keep their type and anything else is `text/plain`, sandboxed with scripts off; a page's ticket answers its share's files under `sandbox allow-scripts` with no connection allowed. `Cache-Control: private, no-store`, `Referrer-Policy: no-referrer`, framed by the app origin alone. A recipient's read counts as a visit and is in the audit log as `file-viewed` through a ticket; the owner's is not. Every refusal is the same **404**. |

The public side of previews is described in [§ Link previews](#link-previews).

## Sharing with people

Contract 1.9. A
share's owner adds people and groups to it, each with switches beyond View: Add, Edit, Delete and
Share with others ([§ Who may call a share route](#who-may-call-a-share-route)). A person holding
Share with others adds people with switches no wider than their own and changes or removes only
the grants they added.

**Nobody learns of a person or group they do not see.** Who sees whom is a server setting
(`whoSeesWhom` in [`GET /api/server/settings`](#updating-the-server)): under `nobody`, also what
a server that never set it reads, a person sees no one and may name no group; under `group` two
accounts see each other while they share a group other than Everyone, and a person may
name such a group they are in; under `everyone` every account that can sign in sees every other,
and a person may name Everyone and any group they are in. An administrator sees every
account and every group in every mode. The picker answers only those the caller
sees; an add names a person the caller does not see, and a group they are not in, exactly as a
name that is no account: `not-found`, after the same statement. A change or removal of a grantee
the caller does not see, on a grant someone else added, answers the same `404 not-found` body as a
name that is no account, after the same statements, and a name no account or group could hold is
answered so before any query names it; a grant the caller added stays theirs to change or remove
whether or not they still see its grantee. A share's people list names, to anyone but the owner,
only what they could name anyway (below), and counts the rest.

**Pause.** While an administrator has paused sharing with people (`POST /api/server/sharing-pause`),
every grant opens nothing to its grantee at every door (the app token, a download ticket, an
upload, the share gate, a grant cookie, a `/site` named grant) while the owner keeps every one;
adding a grant or widening one is refused `409 sharing-paused` ("Sharing with people is paused on
this server.") while narrowing and removing work; a change of owner is allowed; Shared with me
lists nothing; the owner's people list and `people` count still show every grant; and an add's
company-login message is not sent (`not-sent`). Grants are kept, and Resume gives each its access
back. `GET /api/me` carries `sharingPaused` for every account meanwhile.

A grant added, changed or removed (a call that stores a different level, never one that stores nothing) gives the owner's change feed a row for the share in the same transaction (contract 1.11), so the owner's other devices wake and `GET /api/shares/changes` names the share. A grant added or removed also gives the grantee feed a `content` row for everyone the share is shared with, so each of their rows learns its people changed; a change of level moves no count and writes no `content` row, since each person the grant reaches gets a `grant` row of their own. Neither moves `modifiedAt`. Removing the last grant writes the owner's row only, since nobody is left for a content row to reach. Deleting a group, or the account of a person a share is shared with, writes for every share it was shared with the rows removing that grant writes. A change of owner, a group's membership and a share's deletion write their own rows.

| Call | Behaviour |
|---|---|
| `GET /api/people?q=` | Whom the caller may pick: the accounts they see that can sign in, never themselves, whose username starts with `q` or whose name (the company login's, or the one an administrator set) has a word that does (contract 1.11; words are split at a space, so `pet` finds "Anna Petrova"), and the groups they may share with (an administrator any group, anyone else what who sees whom lets them name) whose name starts with `q`, ignoring case, `q` taken in Unicode NFC; at most 50 of each, people by username and groups Everyone first then by name. An empty `q` answers the first 50 of each; a `q` over 64 characters → `400 invalid` → `200 {"people":[{"username","displayName","messageable"}],"groups":[{"id","name","memberCount"}]}`. `messageable` (omitted when false) says the person can be sent a share's link through the company login (below). |
| `GET /api/shares/{id}/people` | View. The share's owner (`{"username","displayName"}`, shown to anyone who views the share) and the grants on it the caller may be told of, oldest first → `200 {"owner":{"username","displayName"},"people":[<row>],"others":n,"messageVia"}`. The owner is told of every grant. Anyone else is told of a grant only when it names them, names a person they see or a group they may name (an administrator: everyone and every group), or was added by them; a person is named whether or not their account can sign in, while the picker also leaves out accounts that cannot sign in; `others` counts the rest (omitted when none), and nothing else about them is answered. Each row carries `kind` (`user` or `group`), `name` (the username or the group id) and `displayName` (the account's name: the company login's when it gives one, else, from contract 1.11, the one an administrator set, `""` for none; or the group's name). For the owner and a person holding Share with others a row also carries the switches `add`, `edit`, `delete` and `share` (all `false` on a linked share), `grantedAt`, `grantedBy` (shown to anyone else only when it is the caller, the owner or a person they see), `canChange` (the caller is the owner or added the grant: exactly what `PATCH` and `DELETE` allow), a group's `memberCount` and a person's `alsoThrough` (the names of the share's group grants that reach them too, to anyone but the owner only the groups the caller is in; omitted when none). No row carries an email, an identity or its checks. `messageVia` is the label of the company login an add can send the link through, for the owner and a person holding Share with others, omitted when none can. A share the caller does not view → `404 not-found`, an administrator's of another account's share included. |
| `POST /api/shares/{id}/people` `{"people":[{"kind","name","add","edit","delete","share"}],"notify","slack"}` | Share with others. Adds or updates each entry's grant in one transaction: 1 to 50 entries, each `kind` `user` or `group` (`400 invalid` otherwise, and for an unknown field); switches wider than the caller's own, or an update of a grant someone else added, refuse the whole call `403 not-allowed` with nothing written, unless the caller owns the share. `notify` (absent: `true`) owes each person the grant newly reaches a notice in their HyperDrop apps. With `slack`, once the grants are stored, each person added for whom the grant is their first way to view the share (never a group's members, never someone who already viewed it through a group) is sent `<actor> shared “<share name>” with you: https://<domain>/app/shared/<id>` through the company login that is on, the actor named by their display name else their username; at most 20 messages per add and 60 per account per hour, within 20 seconds, and a person already sent that share's link within the minute is not sent it again. A message that does not go leaves the grant stored. A Receive Inbox → `409 not-allowed` ("A Receive Inbox can't be shared with people."); a live share has no row (`404 not-found`); a linked share stores View alone → `200 {"results":[{"kind","name","status","message"}]}` in order, `status` one of `added`, `updated`, `not-found` (no such account or group, or one the caller does not see), `owner`, `self`; `message`, only for a person added with `slack` asked, one of `sent`, `failed` (the login refused or did not answer, or no login can send it), `no-identity` (the person has no identity at the login) and `not-sent` (for any other reason, which it does not name: the person viewed the share before this grant, the count, hourly or time limit was reached, or that share's link was sent to them within the minute). Only a message that will be sent counts toward the hour, and a failed send gives its place back. |
| `PATCH /api/shares/{id}/people/{kind}/{name}` `{"add","edit","delete","share"}` | Share with others. Sets the switches named, each optional, and keeps the others, read and written in one transaction. A caller other than the owner changes only a grant they added, whether or not they still see its grantee (`403 not-allowed` for someone else's), and a change that only narrows the grant passes whatever they hold now; any other result must be within their own switches (`403 not-allowed`) → `200 <row>` as in the people list. A `kind` other than `user` or `group` → `400 invalid`; no such grant, a grantee the caller does not see on a grant someone else added, and a name no account or group could hold → `404 not-found`, one body for all of them. |
| `DELETE /api/shares/{id}/people/{kind}/{name}` | Share with others. Removes the grant; a caller other than the owner removes only a grant they added, whether or not they still see its grantee (`403 not-allowed` for someone else's); refusals as for `PATCH` → `204`. Everyone the grant reached stops opening the share at once, unless another grant still reaches them. |
| `GET /api/shares/{id}/history?before=&limit=` | The share's history, newest first, for its owner and for an administrator, who reads any share's (an id naming no share → `404 not-found`); anyone else who views the share → `403 not-allowed`, anyone who does not → `404 not-found` → `200 {"events":[{"at","actor","action","detail"}],"next"}`. `action` is `grant`, `change`, `remove`, `owner`, `upload`, `edit` or `delete`; `detail` names who or what (a grant's switches as `view, add, …`). `limit` is 1 to 100 (default 100, `400 invalid` outside it); `next`, present while older events remain, is the `before` of the next page. Events are kept 180 days. |
| `POST /api/shares/{id}/owner` `{"username"}` | Changes the share's owner: its owner, or an administrator (a web session elevated, else `403 web-elevation-required`). The new owner must be able to sign in and be someone the caller sees (an administrator sees everyone). In one step the share, its stored bytes and its files move to the new owner's storage use; the old owner's change feed reads it deleted and the new owner's reads it added; the old owner keeps a grant of View alone (nothing on a Receive Inbox), recorded as added by the new owner; the group grants the old owner made are recorded as made by the new owner, so they reach the old owner as any member; the new owner's own grant goes; everyone the share is shared with is told it changed; every grant cookie ends; its pin is cleared; links, password, expiry, file links and every other grant stay; the history records `owner`, and the new owner is owed a notification. → `200 {"owner":"<username>"}`. Refused: a body that is not `{"username"}` → `400 invalid`; a share the caller does not view, or a live share → `404 not-found`, and one they view without owning it → `403 not-allowed` (an administrator is refused neither); the current owner named → `400 invalid`; a new owner the caller does not see, that is no account or that cannot sign in → `404 not-found`, one answer; an owner with a storage limit naming a new owner who has none → `403 not-allowed` (an administrator, and an owner with no limit, are not refused); a share showing a server folder the new owner may not use → `409 not-allowed`; a share holding a server folder taken away from its owner, when the caller is no administrator → `409 not-allowed` (an administrator may hand it over, and that folder stays withheld until an administrator widens the new owner's folder access); a share with an upload, a publish or a copy in progress, or a file still uploading → `409 share-busy`; a new owner without room under their quota → `507 quota`, naming none of their figures. These refusals come before an administrator's web elevation is asked. While the change is made, an upload, publish or reservation into the share, or one made in the old owner's name by a request that read the share before the change, is refused `409 share-busy`. |
| `GET /api/users/{name}/shares?limit=&after=` | Admin. A page of the account's shares, Receive Inboxes included, newest first → `200 {"shares":[{"id","name","bytes","receive","linked"}],"nextCursor"}` (`nextCursor` while more remain), which handing them to someone else needs. `limit` default 500, at most 2,000; `after` a page's `nextCursor`, anything else `400 invalid cursor`; unknown account → `404 user-not-found`. |
| `GET /api/groups` | **Admin** (a caller who is no administrator is `403`, so no one else reads a group). Every group, Everyone first, then by name → `200 {"groups":[{"id","name","builtin"?,"memberCount","providerId"?,"externalId"?,"follows"?}]}`: `memberCount` is how many accounts it holds (the name every answer carrying a group gives it; `members` is only the single read's page of people), `builtin` is `"everyone"` for the built-in group, `providerId` and `externalId` name the company-login user group a group follows. `follows`, present only on a group that follows one, is `{"provider","userGroup","label","syncedAt","syncError"?}`: the login's id, the user group's id, its handle (`"@<handle>"`, taken on again by every sync that finds the user group renamed), when its members were last taken from it (`null` before the first sync that worked) and the last sync's error when it did not work (`plan`, `scope`, `gone` or `unavailable`; omitted when it worked). |
| `POST /api/groups` `{"name"}` | Admin. Creates a group (a web session needs its elevation) → `201` the group. A name another group holds, ignoring case (`Everyone` is always held) → `409 group-exists`; an empty name, one over 64 characters, or one holding a control or invisible formatting character (Unicode Cc or Cf: a tab, a zero-width space, a direction override) → `400 bad-name`, for a rename too. |
| `GET /api/groups/{id}?limit=&after=` | Admin. The group (with `follows` as the list gives it) with `"memberCount"` and a page of `"members":[{"username","displayName"}]` by username; `limit` is 500 by default and at most 2,000 (an unusable value is ignored) and `after` the previous page's `nextCursor`, which is absent on the last page. An id that is not a group's, or names none → `404 not-found`. |
| `PATCH /api/groups/{id}` `{"name"?,"follows"?}` | Admin (a web session elevated). At least one field (`400 invalid` for none). `name` renames the group (a held name → `409 group-exists`); a field the route does not name (`enabled` among them: no group has a switch, and Everyone is always on) is `400 invalid`, and renaming Everyone is `409 builtin-group`, both before anything is written. `"follows":{"provider","userGroup"}` makes the group follow that user group of the company login, and **its members are replaced at once by the user group's**, hand-added members included; `"follows":null` stops following and keeps the members. Refused before anything is written, in order: `follows` not both ids (`provider` at most 64 bytes, `userGroup` 256) → `400`; Everyone → `409 builtin-group`; a sync of the group under way → `409 conflict`; an unknown login → `404 not-found`; a login that is off, unverified or of a kind without user groups → `409 provider-not-ready`; a plan without user groups, or an app without `usergroups:read` → `409 no-user-groups` (`"unavailable":"plan"` or `"scope"`); the directory not answering within 20 seconds, or limiting the rate → `503 provider-unavailable` (with `Retry-After` when it named a wait); a user group the login's listing does not hold → `404 not-found`. → `200` the group, and after a follow `"sync":{"added","removed","members","syncError"?}`, the first sync's outcome as Sync now answers it. A `name` sent with `follows` is written first, after every refusal: a follow that fails after that keeps the new name. |
| `DELETE /api/groups/{id}` | Admin. Deletes the group with its memberships and grants; every share it was granted loses it at once, recorded in that share's history as the group removed by the caller, and it leaves every list of default groups → `204`. Everyone → `409 builtin-group`. |
| `PUT /api/groups/{id}/members/{name}` | Admin. Adds the account → `204` (adding a member again changes nothing); the acting administrator is recorded as the one who added them, and a new member is shown the shares the group was granted. An unknown account, or a name that cannot be one → `404 user-not-found` (an administrator sees every account, so it is named); a group that follows a company login's user group → `409 not-allowed` ("This group follows a user group in <label>; change its members there."), nothing changed. |
| `DELETE /api/groups/{id}/members/{name}` | Admin. Removes the account → `204` (removing a non-member changes nothing); a member who leaves a group that holds grants loses that access at once (every request with a grant cookie checks the access rule). The same refusals as `PUT`; a member of Everyone, which holds every account, → `409 builtin-group`. An administrator may remove themselves: they see every account regardless. |
| `POST /api/groups/{id}/sync` | Admin (a web session elevated). Sync now: a group that follows a user group takes its members from it at once → `200 {"added":[usernames],"removed":[usernames],"members":n}`. An answer that holds for the user group keeps the members, is recorded in `follows.syncError` and answers `200` with nothing added or removed and `"syncError":"plan"`, `"scope"` or `"gone"`. The directory not answering within 20 seconds, or limiting the rate → `503 provider-unavailable` (with `Retry-After` when it named a wait), recorded as `unavailable`, members kept. A group following nothing, a sync of it under way, or its link changed while the directory was read → `409 conflict`; the login off, unverified or of a kind without user groups → `409 provider-not-ready`; no such group → `404 not-found`. |
| `GET /api/shared-with-me?limit=&after=` | Shared with me. The shares others have shared with the caller, newest grant first: each is the share as a person it is shared with reads it (the owner's listing row without its password and `hasPassword`, pending uploads, `pinnedAt`, `seenAt`, `notify`, sources and linked entries, file-link keys and visit count) plus `owner`, `ownerName` (their name, when they have one: the company login's, else, from contract 1.11, the one an administrator set), `rights` (`{"add","edit","delete","share"}`, the union of the grants reaching the caller), `grantedAt` and `grantedBy` (the newest grant's time and granter; the granter is named, as in the people list, only when it is the caller, the share's owner or a person the caller sees, and `grantedBy` is omitted otherwise) → `200 {"shares":[…],"cursor","nextCursor"?}`. A share expired, a Receive Inbox, the caller's own, or one whose owner is suspended or expired is not listed. `limit` as the owner's listing (default 100, at most 1,000; an unusable value is ignored), `after` the previous page's `nextCursor` (**400** `invalid cursor` for anything else); each row's files are windowed as the owner's listing windows them. `cursor` is the grant feed's position read before the page, the `since` that continues from this walk. A share whose owner's account lapses by time alone leaves the list on the next full read and is not reported by the feed; an owner suspended or brought back gives the feed an entry for each of their shared shares. |
| `GET /api/shared-with-me/changes?since=&limit=` | The feed behind Shared with me, the way `GET /api/shares/changes` is the owner's: `{"changes":[{"share":<row>,"seq","notify"?,"at"?,"actor"?}|{"removed":"<id>","seq"}],"cursor","more"}`, one entry per share in journal order, its newest state only. `seq` is the journal row the entry was read from. `notify:true` (omitted when false), on a share, says a grant made with Notify on gave the caller the share after the cursor read from and up to `seq`, the desktop apps' signal for the `shareAdded` notice (§ Push notifications): a desktop app tells its owner once per `seq`, and a later change of the same share does not wash the mark out. A `notify` entry also carries `at` (RFC 3339), when the newest such grant was made, the instant the `shareAdded` push judges presence at, so a computer decides who announces at the grant's time (`GET /api/me/presence?at=`), and `actor`, the person who made it as the push names them (their name, the company login's or, from contract 1.11, the one an administrator set, else their username, when the caller sees them; the share's owner always), omitted where the push names nobody. Each entry is built from the share as it is now through the access rule every route applies: a row when the caller views it, else `removed`, whatever the journal said, so no share object is ever sent for a share the caller cannot view. An unparseable, pruned or future `since`, or a row saying the whole list changed (a group changed beneath the caller, sharing with people paused or resumed, who sees whom changed), answers `{"reset":true,"cursor"}`: re-walk `GET /api/shared-with-me` and continue from its `cursor`. An owner suspended or brought back gives an entry for each of that owner's shared shares (`removed` while the owner does not stand). `limit` default 500, at most 2,000; `more:true` means call again with the returned cursor. The live signal is `GET /api/shares/watch`'s `shared`. |

### Groups that follow a user group

A group (never Everyone) can follow one user group of the company login. While it follows, its
members are the accounts bound at the login to the people in the user group, and only a sync
writes them: the follow itself, the daily sync after a complete run, and Sync now. People without
an account here are left out until they have one; a suspended or signed-off account stays a
member. Hand changes are refused (`409 not-allowed`), and following takes the group out of every
list of default groups. A sync finds the followed user group in the login's current list by the
user group's own id, whichever ticked workspace lists it now, and asks its people of that
workspace. Only a user group still in the list and the people it holds replace the members; no
people empties the group only when the list counts no member in it either, and is otherwise
recorded `unavailable` with nothing written. A person removed loses the group's access to its
shares at once. A sync records its outcome only on the link it read, so a group re-linked
meanwhile never takes the old link's answer. Any other
answer keeps the members and records why in `follows.syncError`: `plan` (no user groups on this
plan), `scope` (the app was installed without `usergroups:read`; install it again), `gone`
(deleted, disabled, or in no ticked workspace's list: a user group missing from the list is never
read as empty) or `unavailable` (no answer, a rate limit, or out of time). Stopping following keeps
the members. A login turned off is not synced and its groups keep following until unlinked;
deleting the login unlinks them, members kept.

## Receive Inboxes

A **Receive Inbox** is a share strangers upload **into** through a public page, `/receive/{id}`,
and whose content only its owner reads. On the wire it is a share with `receive: true`; the listing
filter is `?kind=receive`, and a full inbox answers `receive-full`.

**Its content is never served publicly.** Every public read route (`/share`, `/view`, `/download`,
`/zip`, `/site`, `/thumb`, `/card/{id}/poster.jpg`, the status poll) answers an inbox's id with
`404`, as if it did not exist. The one way to read what an inbox holds is the owner's own
authenticated fetch on `/download/{id}/{slug}` with `Authorization: Bearer`; `/view` stays `404`
even then, so nothing a stranger uploads ever renders as a page on any origin.

### Creating and editing an inbox

`POST /api/shares` `{"receive":true,"name","note","maxBytes","maxFiles","password"}`:

- `name` is required: it titles the upload page.
- `note` (at most 500 characters) is shown on the upload page.
- `maxBytes` (`0`: no cap of its own; the owner's quota still applies) bounds what the inbox holds
  in total. `maxFiles` (`0`: the server's bound) bounds its file count, and can only lower the
  server's bound of 10,000 files; a larger value is stored as 10,000. Negative caps → `400`.
- `password` gates the upload page exactly as it gates a share.
- A manifest, an `entry`, an expiry, a reservation, `media`, `listing`, `text` or a source beside
  `receive` → `400`. An inbox has no expiry: closing it is the off switch.

`PATCH /api/shares/{id}` takes, on an inbox only (`400` on any other share):

- `closed`: `true` closes the upload page, `false` reopens it;
- `note`;
- `notify`: whether arrivals are announced on the owner's devices (on by default);
- `seenAt`: the owner's read mark. It only moves forward (the server keeps the later of the stored
  and the sent time), so a device running behind cannot rewind another's. Files committed at or
  before it are not new.

`name` and `password` change as on any share. The caps cannot be changed after creation.

An inbox's share view always carries `notify` (`true` or `false`, never absent), and `seenAt`
once set. The owner's reads (`GET /api/shares/{id}` and the inbox listing) add `incoming`, the
uploads in flight: `[{"name","bytes","total","by"}]`, `bytes` being what has landed so far and
`total` what the sender declared. The owner's watch answers the same entries as they move
([§ Watching for changes](#watching-for-changes)), and an upload leaves `incoming` before its
commit is journaled, so a row read after an upload ends never shows it arriving. `by`, and
`uploadedBy` on a committed file, group one sender's files: they carry the sender's grouping
token (below), empty for a sender without one. None of this appears on any public route.

The default listing leaves inboxes out; `GET /api/shares?kind=receive` lists only them. The
empty-share sweep never deletes one, and anonymous uploads are charged to the inbox owner's quota.

### The public upload page

`GET /receive/{id}` serves the page: the inbox's name, its note and a drop zone whose script
uploads each picked file with the PUT below and shows its progress. It never lists what the inbox
already holds. A closed inbox, and an open one holding as many files as it takes, render the page
in that state (`200`). A protected inbox shows the password form first (the same access cookie and
lockout as a share; `?pw=` works). An ordinary share's id → `404`. A link unfurler gets a card with
the name and note.

`PUT /receive/{id}/files/{name}` is the server's one anonymous write. The checks, in order:

1. the id is an inbox (`404` otherwise);
2. a protected inbox needs a valid access cookie (`401` JSON otherwise; no password form);
3. the inbox is open (`403 closed`);
4. `{name}` is one path segment, NFC, valid UTF-8, with no control character and no bidirectional
   formatting character, since the owner reads it in a notification and a terminal (`400`
   otherwise). The characters that render as nothing (U+00AD, U+180E, U+200B, U+FEFF, U+2060 to
   U+2065, U+206A to U+206F, U+FFF9 to U+FFFB, the tag characters U+E0000 to U+E007F) and the line
   and paragraph separators U+2028 and U+2029 are removed first, so the stored name is the one
   the owner reads; U+200C, U+200D and the variation selectors stay. A name left empty is `400`;
5. no `Content-Encoding` (`400`) and a `Content-Length` (`411`), so the caps are checked before
   the first byte;
6. the caps: the inbox's file count and `maxBytes` (`413 receive-full`);
7. the owner's quota (`507 quota`), before anything is staged or declared;
8. a slot among the anonymous uploads in flight: at most 16 into one inbox, 8 from one address
   (an IPv6 address by its /64) and 64 on the server (`429 rate-limited` with `Retry-After: 10`,
   refused rather than queued);
9. the disk (`507 no-space`): the whole file must fit what is usable now, and while it lands it
   holds a rolling window of at most 64 MiB, admitted again as its bytes arrive, with anonymous
   uploads together holding at most half the usable space (a window refused mid-body ends the
   upload with its part and row removed); and, at commit, the owner's quota (`507 quota`, in the
   same words as step 7) and the caps again (`413 receive-full`), so a file over a cap never
   commits.

A `{name}` the inbox already holds, or one another upload in flight has claimed, is renamed
(`report.pdf` → `report 2.pdf`, up to `report 1000.pdf`; a name taken that often →
`413 receive-full`), so a second sender never overwrites the first. A body that sends nothing for
a minute, or whose connection ends first, ends the upload with `408 body-incomplete`, its staging and
pending row removed. → `201 {"name","size"}`:
no slug, nothing an uploader could fetch back. `name` is the name sent, never the name stored.

**The sender's grouping token.** The upload page sets `hdv_<id>`: 16 random bytes as base64url,
`HttpOnly`, `SameSite=Lax`, `Secure` under TLS, host-only, scoped to `Path=/receive/<id>`, for 12
hours. The PUT only reads it, never mints one (minting there would turn one cookieless sender into
one group per file), and only a value in the minted shape is recorded. It carries **no authority**:
no gate reads it, and a protected inbox still asks every upload for the access cookie.

## Linked shares

A **linked share** serves a folder or file that already lives on the server's own disk (a NAS
shared folder, say), live, without copying it. Nothing is uploaded and no quota is charged; the
share lists what the folder holds at the moment it is read.

### What a linked share may reach

Two boundaries decide it, and they answer different questions:

- **The server's roots** decide what this install may ever read: `HYPERDROP_LINKED_ROOTS` (fixed
  directories, each named by its base name) and `HYPERDROP_LINKED_SCAN` (parent directories whose
  readable top-level subdirectories each become a root of their own name), see
  [`docs/configuration.md`](configuration.md#environment-variables). A path is written root-relative:
  `photos/2024` is the folder `2024` inside the root named `photos`. The roots gate **every serve**.
- **An account's `sourceRoots`** allowlist decides which of those an account may share from. It
  gates **creating** a linked share and browsing. An administrator has no allowlist: it reaches
  every root. Narrowing an account's list (or demoting it) revokes the existing sources it no
  longer covers, and widening it restores them, links unchanged (see
  [§ Accounts (admin)](#accounts-admin)). The verdict reads the list alone, so a volume that is
  unmounted this minute revokes nothing.

A candidate path is checked in this order: not a clean relpath, or any segment starting with
`.`, `@` or `#` (names no share ever lists) → `400 bad-source`; outside the caller's reach →
`403 source-forbidden`; nothing on disk → `404 source-missing`.

Every byte of a linked share is opened through an `os.Root` rooted at the server root that holds
the source, so a symlink planted inside cannot reach anything outside it. The walk never enters a
symlinked directory; a symlinked file is listed only when its target is a regular file inside the
same source and no hop passes a hidden name.

### Browsing the server's folders

| Call | Behaviour |
|---|---|
| `GET /api/sources` | *Compressed.* `{"roots":[{"path","name"}]}`: every server root for an administrator; for anyone else, each `sourceRoots` entry whose root is currently present. `?all=1` is an admin-only assertion: it changes nothing for an administrator and is `403 source-forbidden` for anyone else. |
| `GET /api/sources/browse?path=<root-relative>` | *Compressed.* One level of a folder: `{"path","dirs":[{"name","mtime"}],"files":[{"name","size","mtime","viewable"}],"truncated"}`. Hidden names and every symlink are left out. At most 1,000 entries (`truncated:true` past it); the read itself is bounded, so a truncated answer is a sorted window of the folder, not its alphabetically first names. A folder's `mtime` is the newest modification time among the files directly inside it (reading at most 2,048), or its own when it holds none. A path that is a file → `404 source-missing`. |
| `GET /api/sources/file?path=<root-relative>` | *Compressed.* One file's bytes, to look at a pick before it becomes a share: `Content-Disposition: attachment`, `Content-Type` from the name, `Cross-Origin-Resource-Policy: same-origin`, Range and conditional requests. A folder → `400 bad-source`. Nothing is created or charged. |

### Creating and editing one

`POST /api/shares` takes `"source":"<root-relative path>"` or `"sources":[…]` (both together →
`400 bad-source`). Every path passes both boundaries and must resolve, or the whole share is
refused with that path's code. Two sources with one base name → `400 bad-source`. A source
alongside `receive` → `400 source-exclusive`: an inbox holds only what strangers send. A source may
sit beside a `files` manifest and uploads; a manifest path that would list on top of a source's
entry → `400 path-taken`. With `media:true` the gallery gate reads the first walk, and a refusal
deletes the share it just made. → `201` with the share view, the first walk included.

`PATCH /api/shares/{id}` takes:

- **`sources`**: the whole list, validated as on create (`[]` removes every source);
- **`linked`**: what each source **shows** of its walk:
  `{"linked":{"<source>":{"fixed":true|false,"hide":["<rel>"],"show":["<rel>"]}}}`, paths relative
  to the source. `fixed:true` walks the source now and fixes it to what it holds (doing it again
  re-takes the snapshot); `fixed:false` returns it to live. `hide` takes a file or folder out of
  what the source shows, matched on a path-segment boundary, without touching the disk; `show`
  undoes it. A hidden entry's link dies, and comes back with the same slug when it is shown
  again. Applied after `sources`, so a source added in the same request can be filtered in it.
  Refusals: a key that is not one of the share's sources → `400 not-a-source`; a `hide` path that
  is not clean → `400 bad-source`; fixing a revoked source → `409 source-revoked`, an unreadable
  one → `404 source-missing`, one whose walk passes 10,000 entries → `400 source-too-big-to-fix`;
  more than 20,000 filter paths across the share → `413 linked-filter-too-big`; on an inbox →
  `400 source-exclusive`.

### How it lists and serves

- The file list is a **live walk** taken on every read, capped at 10,000 entries, never stored. A
  public read reuses a walk for up to 2 seconds.
- A linked entry's slug is minted the first time its path is listed and kept for the life of the
  share, so a file that disappears and comes back serves under the same link. A source removed
  from the share takes its slugs with it.
- With **one** source the entries list bare. With **several**, each lists under its source's base
  name (a folder's files below it, a file as itself); a share that gains a second source moves its
  entries under that name, slugs and all, so a link copied before still serves the same file.
- Linked entries carry `"linked":true`, `committedAt` is the file's modification time, and they
  have no `sha256` or `addedAt`. A stored upload at the same relpath shadows the linked entry.
- **Uploads beside sources** are allowed: a ranged PUT, a batch and a folder record are accepted,
  and only a path that would list on top of an entry a source serves is refused
  (`400 path-taken`). Deleting or moving a linked entry → `409 share-linked`: it belongs to the
  folder, not to the share.
- `totalSize` counts stored and linked bytes alike; the owner's quota and `GET /api/usage` count
  stored bytes only.
- **When no source can be read** (unmounted, permissions changed), the share view carries
  `sourceMissing:true`, every public page of the share answers a "not available on this server"
  page (`200`, `no-store`) rather than `404`, and the status poll answers `{"unavailable":true}`.
  The owner's bearer fetch on `/download` answers `404 source-missing` instead, since a client
  would save the page as the file. A subfolder that cannot be read is skipped and the rest lists.
- A revoked source lists and serves nothing; when every source is revoked or missing, the share
  reads as unavailable.
- `/zip/{id}` of a share with a source streams without `Content-Length`, the folder's files being
  read as the archive is written; a file gone mid-stream is skipped.
- The empty-share sweep never deletes a linked share.

The share view reports each source under `linked`, keyed by the source path:
`{"fixed":true,"hidden":3,"revoked":{"at":"…","files":12}}`, each part *omitted when empty*; a
source with no filter and no revoke is absent. `revoked.files` is how many entries the source
listed when it was revoked, omitted when it could not be read then.

## Live shares

A **live share** publishes its links at once and serves every byte on demand from the sharer's
own running client: the server relays and stores nothing, and charges no quota. While nobody
downloads, nothing moves. A live share lives in the server's memory, not its database, and ends
when its sharer ends it or stops answering for longer than the grace period
(`HYPERDROP_LIVE_SHARE_GRACE`, 5 minutes by default).

Every route here takes the bearer token and is owner-scoped; an id the caller does not own answers
`404`, indistinguishable from an unknown one. JSON bodies are at most 64 MiB
(`413 body-too-large`) and decoded strictly.

### Creating one

`POST /api/live-share`
`{"name","folder","password","zipSize","listing","entry","files":[{"path","size","mime","mtime"}],"resume"}`

- `files` is required and is the whole share: at most 100,000 entries (`413 manifest-too-big`),
  each path a valid relpath and unique, each size not negative (`400` otherwise). `mime` is the
  sharer's type for the file (an unparseable one is served as `application/octet-stream`); `mtime`
  is RFC 3339.
- `name` follows the rule a stored share's name does; `password` works as on a stored share.
- `zipSize` is the exact length of the share's zip as the sharer's client will produce it, which
  lets `/zip/{id}` declare `Content-Length`; it is not echoed back.
- `listing:true` forces the listing for one file; `entry` (one of `files`) makes the link open that
  page; the two together → `400`. A gallery is chosen later with `PATCH`.
- `resume` re-attaches to a share the caller still owns inside its grace period, keeping its id,
  slugs, name, password and choices: the manifest must match exactly (`folder`, `zipSize` and every
  file's path, size, type and mtime) or → `409 live-share-resume-mismatch`; an ended or unknown one
  → `404 live-share-ended`. → `200` with the share view.

A new live share → `201` with the same share view a stored share answers, every file's slug
minted, its `viewable` judged from the sharer's type (the server never sees the bytes to sniff
them). Nothing in any response marks a share as live. At most 3 live shares per account
(`429 too-many-live-shares`); a new one also spends a token of the share-creation rate limit
(`429 rate-limited`, administrators exempt), checked first.

### Serving it

| Call | Behaviour |
|---|---|
| `GET /api/live-share/{id}/jobs` | The sharer's long poll for work. Parks up to 20 seconds, then → `{"jobs":[{"job","kind","path","start","end"}],"visitors":N}` (`jobs` never `null`, at most 256 per answer). `kind` is `file` (with `path`, `start` and `end`, `end:-1` meaning to the end) or `zip` (`path` is the folder of a `?dir=` zip, empty for the whole share). An unclaimed job is offered again on every poll until it is claimed or failed, so a client de-duplicates by `job`. `visitors` is the share's visitor count. While a poll is parked the share is online. Two parked polls of a share are held waits like a share watch, outside their address's running requests; a third waits as a running request. |
| `POST /api/live-share/jobs/{job}` | The bytes for one job, with `Content-Length` set (the range's length, or `zipSize`). The server pipes the body straight into the waiting visitor's response and keeps no copy; a slow visitor slows the sharer's upload by TCP backpressure. → `200 {"ok":true}`. A body that ends short, stalls (60 seconds without a byte), or whose visitor leaves → `400` "transfer interrupted", and the visitor sees a broken response rather than a short file. A job that is unknown, another account's, already claimed or abandoned → `404`. |
| `POST /api/live-share/jobs/{job}/error` `{"code"}` | The sharer cannot serve this job → `200 {"ok":true}`. `code` is a short string, at most 4 KiB of body; empty → `400`. The visitor's answer depends on it: `live-share-ended` → `404`; `source-changed` (the file changed on the sharer's device) and `source-gone` (it is no longer there) → `409` with a plain-text sentence; anything else → `503` as for an offline sharer. |
| `PATCH /api/live-share/{id}` | Changes a running share → `200` with the share view. `addFiles` adds files (a path already served is replaced in place and keeps its slug); `replaceFiles` swaps the whole manifest, keeping the slugs of paths it still holds (not together with `addFiles`); `zipSize` replaces the archive length, together with a file list only; `listing`, `media` and `entry` set what the link opens (one at most on the resulting share; `media:true` passes the gallery checks); `name`; `password` (`""` removes it, and any change revokes existing cookies); `expiresInSeconds` (`0` removes the expiry). Nothing to change → `400`; the manifest checks of create; more than 100,000 files in the resulting share → `413 manifest-too-big`. A refused request changes nothing. The caller must already be serving any path it adds. |
| `DELETE /api/live-share/{id}` | Ends the share → `200 {"ok":true}`; every job still waiting fails with `live-share-ended`. Deleting the account ends its live shares too. |

### What a visitor sees

The public routes reach a live share through the same gate as a stored share (password, expiry,
suspended owner, no-embed), falling back to the live registry when no stored share has the id.
`/site` relays a live website's pages and assets. The differences are all in serving bytes:

- **The sharer is offline** (no parked poll for 10 seconds): `/view`, `/download`, `/site` and
  `/zip` answer `503` with `Retry-After: 30` and a plain-text sentence. The listing still renders,
  with an offline note.
- **A visitor waits up to 30 seconds** for the sharer's client to take the job; past that, `503`.
- **A share holds a limited number of visitor transfers at once**, waiting or streaming: 32 to
  start, and more while one more transfer still adds speed on the sharer's uplink, up to what
  the server's memory pays for. One more waits in the share's line (twice the limit long) for up
  to 30 seconds and never reaches the sharer meanwhile; a full line, or a wait past its 30
  seconds, answers `503` with `Retry-After: 5`, to a browser opening the link as a page that asks
  again by itself. One visitor address (an IPv4 address, or an IPv6 address's /48) holds a tenth
  of the limit, at least 3, places in line included: its further requests wait up to 30 seconds
  for one of its own to end, and then get the same `503`. So it takes at least ten addresses to
  hold a share.
- **Turns are fair by address.** A freed place goes to the waiting visitor whose address holds
  the fewest places, the longest-waiting of them first.
- **No place is held idle while someone waits.** While the line is not empty, a streaming
  transfer whose visitor takes under 1 KiB/s over 20 seconds is ended and its place goes to the
  line. Only the visitor's own delay counts, never the sharer's, and nothing is ended while
  nobody waits. The response ends as a dropped connection does, short of its `Content-Length`,
  so a download manager or a video player resumes with a `Range` request.
- These bounds protect the sharer's computer and connection and raise the cost of occupying a
  share; they do not make a public link impossible to occupy
  ([security model](security.md#guessing-and-rate-limits)). A share password does: a visitor
  without it never reaches a transfer.
- **The ETag** is `"<size>-<mtime in Unix nanoseconds>"`, from the manifest. It is strong because
  the sharer's client re-checks size and mtime before every transfer and refuses to serve a file
  that changed.
- **Range** takes a single range only (`bytes=a-b`, `a-`, `-n`); several ranges, an unparseable one,
  or one starting past the end are answered with the whole file (`200`). `If-Range` compares the
  ETag.
- **HEAD** is answered from the manifest and never reaches the sharer.
- **No compression**, ever.
- **Link unfurlers** get the card, never a job; a live share's card never offers the video itself.
- **`/zip`** declares `Content-Length` only for the whole share and only when `zipSize` was sent;
  it is not resumable.
- A failure after bytes have started has no status left to change: the visitor sees a truncated
  response.

## Server administration

### Health

`GET /api/health` takes no authentication and answers on every host and on port 80 as well:

```json
{"status":"ok","version":"1.0.0","serverID":"…","arch":"amd64",
 "domain":"share.example.com","updateOverAPI":true,"sources":true,
 "loginProviders":[{"id":"…","kind":"slack","name":"Slack","label":"Example"}]}
```

| Field | Meaning |
|---|---|
| `version` | The contract version ([§ Versions](#versions-and-the-client-header)). |
| `serverID` | A stable, non-secret identifier of this install, derived from the volume secret: it survives restarts, updates and address changes, and changes with a fresh data volume. A client that bound a saved server to a `serverID` should refuse it when the same address later answers another one (or none): the box was replaced and its shares are not the ones the client knows. |
| `arch` | The architecture the binary was built for (`amd64`, `arm64`), so a client updating the server sends the matching build. |
| `domain` | The domain the server serves, so a client that joined by IP address can move its links onto the name, after checking that the name answers with the same `serverID`. A free name is reported only once it is connected. Omitted when there is none. |
| `updateOverAPI` | `true` when `POST /api/server/update` can work here (the install has the root updater). |
| `channel` | The install manager that owns the binary (`synology`: update it in Package Center). |
| `platform` | `dsm7` or `dsm6` on a Synology package. |
| `sources` | `true` when the server has at least one linked-share root. |
| `aiApps` | Contract 1.10: `true` while AI apps may connect at `/mcp` ([§ AI apps (MCP)](#ai-apps-mcp)). |
| `web` | `true` when `/app` serves the [web client](#the-web-client): its switch is on and a bundle this server serves is installed. |
| `loginProviders` | Contract 1.9: the company logins an app can [sign in with](#signing-an-app-in-with-a-company-login) now, `[{"id","kind","name","label"}]`, the list `GET /api/web/login-options` answers. `kind` is an open string (`slack` today; an app shows a kind it does not know as `Continue with <name>`), `name` the kind's own name and `label` the workspace's. Omitted when there is none. |

It deliberately carries nothing about load, disk or accounts.

### Usage and logs

| Call | Behaviour |
|---|---|
| `GET /api/usage` | Admin. `{"mode":"vps","totalBytes","usedBytes","freeBytes","hyperdropBytes","reservePercent","reserveBytes","health","shares":{"count"}}`, plus `memTotalBytes`, `memAvailableBytes` and `load1` when the system reports them. The disk figures are for the filesystem holding the data directory; `hyperdropBytes` is what every share stores. `health` is the server's own verdict (below). A `user` reads its own figures from `GET /api/me`. |
| `GET /api/admin/log?tail=N&skip=K` | Admin. The last `N` lines (default 2,000, at most 5,000) of the server's log as `text/plain`, leaving out the newest `K` (default 0), which is how a reader pages back; a value that is not a non-negative number → `400 bad-request`. The log holds boot, shutdown, housekeeping, certificate and address events, and every response of status 400 or more as the route's **pattern**, its status, its code and the share id, never the request path, so no token or password reaches it. |

`health` is `{"level":"ok"|"warn"|"critical","reasons":[{"code","text"}]}`, the worst of these
signals, each failing one adding a reason with a stable code and a sentence:

| Signal | `code` | Warn | Critical |
|---|---|---|---|
| Disk | `disk-low` | room for new shares (free space minus the reserve) under 100 MB, whatever the disk's size | free space under the reserve, where uploads fail |
| Memory | `memory-low` | under 15% available | under 8% |
| Restored database | `db-recovered` | the last boot restored the database from a backup (for a week; the text names the backup's date) | never |
| Missing files | `files-missing` | a daily pass (and the boot) found stored files absent from disk; the text counts them and says to restore the data folder from a backup | never |
| PROXY header | `proxy-header` | 3 or more PROXY headers from public addresses within the last hour; the text never names them | a private source sent a header it may not (an unlisted proxy) or a listed proxy sent none; the text names the address and the fix |
| Address change waiting | `address-pending` | an address change asked for on the Synology package (`HYPERDROP_ADDRESS_REQUEST`) waits until the new address is proven; the text names it and why | never |
| No certificate yet | `certificate-pending` | the served domain has no certificate in storage yet, so every HTTPS handshake is refused until Let's Encrypt issues one; the text names the domain and the two router forwards | never |

There is no share-count ceiling: nothing the server holds in memory grows with the number of
shares.

### Updating the server

| Call | Behaviour |
|---|---|
| `GET /api/server/settings` | Admin. `{"autoUpdate","selfUpdate","updateAvailable","desktopSignIn","defaultGroups","codeSignIn"}` (plus `"requireTwoFactor":true` while that switch is on; `"aiApps":true` while [AI apps](#ai-apps-mcp) may connect; contract 1.9 adds `"whoSeesWhom"`, `nobody`, `group` or `everyone` as [Sharing with people](#sharing-with-people) describes, `nobody` while it was never written, omitted only when it cannot be read, and `"sharingPaused":true` while sharing with people is paused; and the [audit log](#the-audit-log-switch)'s `"auditLog":true` and `"auditState"` while it is on, `"auditRetentionDays"` (the retention chosen, a lowered one while it waits), `"auditEntries"` and `"auditBytes"` while it is on or has a file, and `"auditRetentionEraseFrom"` (RFC 3339), `"auditRetentionChangedBy"` (a username) and `"auditRetentionInEffectDays"` (the retention that keeps entries until then) only while a lowered retention waits to take effect, each absent otherwise), plus when known `latest` (the newest released version), `checkedAt`, `failed:{"version","reason","at"}`, `lastAutoUpdate:{"from","to","at"}` (for 14 days) and `notices:[{"key","title","body"}]`, the update reminders due now. `selfUpdate` is what the server will do: `on` (it installs releases itself), `off` (an administrator turned that off), `failed` (the newest release failed to install), `manual` (it cannot install on its own: no root updater, the release check is off, or the build is not official) or `nas` (Package Center updates it). `webApp` is the [web client](#the-web-client): `{"enabled","installed"}` with optional `updatePolicy` and `bundledVersion` from 1.15, plus when known `version` and `build` (the installed bundle), `latest` (the version the last read of the web manifest picked, or the current install's when that is newer and still served), `checkedAt` and `failed` (why the last fetch failed). `desktopSignIn` is whether a computer may [sign in with a phone](#signing-a-computer-in-with-a-phone): `true` unless an administrator turned it off. `domainChanges` (omitted when empty) lists the moves of the server's address in the last 7 days, at most 8, oldest first, each `{"key","title","body","at"}`. `loginTrustNotices` (contract 1.9, omitted when empty) lists the SAML logins' trust changes of the last 7 days, at most 8, oldest first, each a daily metadata read taking up other certificates or another sign-in address, `{"key","title","body","at"}`; a change of a login since deleted is left out. |
| `PATCH /api/server/settings` `{"autoUpdate":bool,"webApp":bool,"webUpdatePolicy":"server"\|"automatic","desktopSignIn":bool,"requireTwoFactor":bool,"defaultGroups":["<group id>",…],"codeSignIn":bool,"whoSeesWhom":"nobody"\|"group"\|"everyone","auditLog":bool,"auditRetentionDays":n,"aiApps":bool}` | Admin. `requireTwoFactor` turns on the rule that any account without a confirmed second factor that signs in after the switch is turned on must enrol first (devices signed in earlier keep working; off lifts it at once). An account that is not an administrator, is bound to a company login and has no password of its own is not held by it: the company login stands in for the factor, and the account is held from its next request once it is unlinked. The body carries the caller's own `currentPassword` and `totp` (headers `X-HyperDrop-Password` and `X-HyperDrop-TOTP` on the web route), required; a refusal the request would get anyway comes first and spends no code. Any field may be left out, not all of them. → the `GET` document. Turning `autoUpdate` on clears a recorded failure and checks at once. Turning `webApp` off signs every web session out; turning it on requests a check only in automatic mode. Turning `desktopSignIn` off drops every computer's sign-in request waiting. A body that names none or is otherwise malformed → `400 invalid`; `autoUpdate` on a Synology package, a server that cannot install on its own, or a build that is not official → `409 self-update-unavailable`, and then no switch moves. `webApp` and `desktopSignIn` switch on every server. `defaultGroups` is the group ids an account an administrator creates joins when its form names none, besides Everyone, which every account is in; with none stored it reads as none, as `[]` does, and a group deleted leaves the list. An id that is no group is `404 not-found`, before the step-up is read, so it spends no code. `GET` answers it as `"defaultGroups":[ids]`. `codeSignIn` (contract 1.9) allows an app with no browser to [sign in with the company login](#signing-an-app-in-with-a-company-login) by a typed code; off until turned on. `whoSeesWhom` (contract 1.9) sets who sees whom; a value that is none of the three is `400 invalid`, before the step-up is read. A change opens no share and closes none. `auditLog` and `auditRetentionDays` (contract 1.9) are the [audit log](#the-audit-log-switch)'s switch and retention. |
| `POST /api/server/sharing-pause` `{"paused":bool,"currentPassword","totp"}` | Admin, contract 1.9, with the [step-up](#step-up). `paused:true` pauses [sharing with people](#sharing-with-people): every grant cookie ends, and Shared with me answers its feed `reset:true` once; `paused:false` resumes, with one more reset. Pausing a paused server or resuming a running one changes nothing. → the `GET /api/server/settings` document. A body without `paused`, or otherwise malformed → `400 invalid`, before the step-up is read. |
| `POST /api/server/who-sees-whom/answer` `{"answer","everyone":true}` | Admin, contract 1.9, no step-up: the Yes to the question the second account's create asks (`POST /api/users`). `answer` is that create's `whoSeesWhomAnswer`, a one-time capability held in memory: 32 random bytes, 10 minutes, bound to the account and the token that made the create, gone after its first presentation whoever presents it; at most 4 live per account and 64 per server. A live answer of this caller's token sets who sees whom to `everyone` → the `GET /api/server/settings` document. An answer spent, expired, forgotten by a restart or presented by any other token → `404 not-found` (the client then offers the setting with its step-up). The answer applies only while who sees whom still reads `nobody`: a mode chosen after the create stands, and the answer is refused `409 who-sees-whom-changed` ("Who sees whom was changed after this person was added. Change it in Team settings."); a refused or failed write spends the answer too. `everyone` other than `true`, or a malformed body → `400 invalid`. |
| `POST /api/server/update` | Admin, never judged against the version window (it is how a server that is too old is fixed). The body is the new server binary, uncompressed, at most 256 MiB. Headers: `X-HyperDrop-Password` and `X-HyperDrop-TOTP` (the step-up, carried in headers because the body is the binary), `X-HyperDrop-Signature` (the release signature file, standard base64), and optionally `X-HyperDrop-Signature-MLDSA` (from 1.20, the raw ML-DSA-65 signature in standard base64; refused when it does not verify) and `X-HyperDrop-Arch`. → `202 {"staged":true,"bytes","startedAt"}`; the swap, the restart and the health check happen after the response, so watch `GET /api/health` for the new `version`. |

`POST /api/server/update` refuses, in this order: no update directory here →
`501 update-unsupported`; the caller has no second factor → `403 totp-setup-required` (this route
hands over root on the box, so it never rests on one factor); the step-up refusals; another
architecture → `400 arch-mismatch`; a signature header that is not base64 → `400 bad-signature`;
then while staging: a body that broke off → `400`; over 256 MiB → `413 body-too-large`; not an ELF
binary → `400 not-a-server-binary`; no signature → `400 unsigned-binary`; a signature that does not
verify (another key, other bytes, another architecture, an older version) → `400 bad-signature`;
the database backup taken before every update failed → `500 backup-failed`. How the staged binary
is then verified and installed as root is in [`docs/security.md` § Updates](security.md#updates).

| | |
|---|---|
| `POST /api/server/update/latest` | Admin, for a client with no binary to send (the web client). The body is JSON `{"currentPassword","totp"}`, decoded strictly. The server reads its release manifest and stages the newest release through the same download, length, SHA-256, decompression-bound and release-signature checks as its daily self-update, whether or not automatic updates are on. Refuses, in this order: a box that cannot install a release itself (a NAS, no root updater, an unofficial build) → `501 update-unsupported` with the reason; the caller has no second factor → `403 totp-setup-required`; the step-up refusals (an elevated web session skips only the code); a release already staged and waiting for the installer → `409 update-in-progress`; the manifest or the release could not be fetched or verified → `502 update-failed`. Already on the newest → `200 {"updated":false,"reason":"already current"}`; staged → `202 {"version"}`, and the swap, restart and health check follow the response as for `POST /api/server/update`. |

### The audit log switch

The audit log (contract 1.9) records who did what on the server into its own file beside the
database, `audit.db`. A server installed with contract 1.11 or later starts with it on unless
its install chose off (`HYPERDROP_AUDIT_LOG=0`, [configuration](configuration.md)); a server
installed earlier keeps its switch, off unless its install or an administrator turned it on.
While it is off nothing is stored and no file is created. `PATCH /api/server/settings` `{"auditLog":true}` turns it on,
with the step-up every field there takes: the switch is stored, then the file is created and its
first entry is `audit-on`, naming the administrator, their address and their app. Off removes the
switch, then writes what the log holds and `audit-off` as its last entry; nothing that happens
after the answer is recorded, and the entries already written are kept until their retention
ends. The switch moves before the file in both directions, so a server stopped in between starts
in the state asked for and writes the missing `audit-on` or `audit-off` itself, as the operator's. `{"auditRetentionDays":n}` sets how long an entry is kept, 30 to 3,650 days (365 until set;
outside that range `400 invalid`), and is refused `409 audit-log-off` while the log is off and has
no file. A value below the retention in effect waits 7 days: it is answered as
`auditRetentionDays` with `auditRetentionEraseFrom`, when it takes effect,
`auditRetentionChangedBy` and `auditRetentionInEffectDays`, and until then entries are kept by the retention it lowers. Raising the
retention, or choosing the one in effect, takes effect at once and drops a pending lowering;
another lower value replaces it and restarts the 7 days. The `audit-retention` entry is written at
the change, with `eraseFrom` in its detail for a lowering, and every other administrator is told
(`auditRetention`, [§ Push notifications](#push-notifications)). A retention that cannot be read is never
taken as 365: the hourly pass deletes nothing until the next hour, and the settings document
answers `500` rather than a retention it did not read. A file that cannot be created or written when the log turns on answers
`503 audit-log-unavailable` with the switch back off. A move that has not finished within 10
seconds answers the same code: the change goes on unless it had not yet begun (another move of
the switch held it that long, and then it never starts), so a client reads the settings document
again to learn where the switch stands. The other fields of a request that turns
the log off are applied before it, so they have moved even when the answer is this 503. The
settings document never opens the file: `auditEntries` is the count the server keeps as it writes
and prunes, and `auditBytes` the file's size on disk. A file that breaks while the log is on
stops nothing: requests are served as before, and once the log has not been able to record for
10 minutes the settings document answers `"auditState":"failing"` (`"paused"` while the volume
is short of space). On a server that pushes (a push relay configured), a restart inside such a
stretch does not end it, the state staying until the log has written again; on one that does
not, the state is empty after a restart until the log has again not recorded for 10 minutes. The operator's `hyperdrop-server audit-log on|off|status` stores the same
switch on the box; the running server follows it within a minute, recording the change as the
operator's.

### Reading and exporting the audit log

Administrators only, and a web session reads only while elevated (`POST /api/web/session/elevate`),
even on these `GET`s, since the answers hold visitors' addresses and every account's activity: an
unelevated session is refused `403 web-elevation-required`. A device token reads with the bearer
alone. Both read the file whether or not the log is on: with no file they answer no entries, and
with the log off they still answer the entries it kept.

An entry is `{"seq","at","actorKind","actor","address","agent","visitor","via","action","result","shareId","shareName","filePath","fileSlug","target","detail"}`.
`seq` increases with each entry. `at` is a string, RFC 3339 in UTC with its nanoseconds (trailing
zeros dropped, `2026-11-01T06:00:00.123456789Z`), written the same in the list, the CSV and the
JSON Lines. `detail` is an object whose shape follows the action, or `null`.

| Call | Behaviour |
|---|---|
| `GET /api/audit?before=&limit=&actor=&address=&share=&action=&kind=&from=&to=&outside=1` | → `{"entries":[…],"nextBefore":seq}`, newest first, `Cache-Control: no-store`. `limit` is 1 to 500 (100 when absent); `before` answers the entries below that seq, and `nextBefore` is the `before` that reads the next page, absent on the last. The filters combine with AND: `actor` an account name and `address` an IP address, each exactly; `share` a share's id exactly when the value is in an id's shape and names a share in the log, and otherwise any part of a share's name, case ignored for ASCII; `action` an action word; `kind` one of `security`, `admin`, `directory`, `share` or `access`; `from` (at or after) and `to` (before), RFC 3339 times; `outside=1` what was sent outside: a share's links going on (`share-created` with its links on, `links-on`, `file-link-minted`) and every access entry a visitor made. A parameter given twice, one the route does not take, or a value out of range → `400 bad-request`. |
| `POST /api/audit/export-ticket` `{"format":"csv"\|"jsonl","after","actor","address","share","action","kind","from","to","outside":bool}` | The web client's way to an export, which the browser downloads without the session. → `{"url":"/api/audit/export?t=<ticket>"}`, `Cache-Control: no-store`. The ticket is 32 random bytes, kept in memory only (a restart forgets it), spent by one export, valid for 2 minutes, and bound to the account, the session or device token that asked for it, the filter and the format. `format` is required; `after` is a seq, 0 or more; the rest are the list's filters. A value out of range → `400 invalid`; an unknown field → `400`. An account holds at most 8 live export tickets and the server 256 → `429 too-many-tickets`, `Retry-After: 5`. |
| `GET /api/audit/export?format=csv\|jsonl&after=&…` | The entries, oldest first, as a streamed download: `Content-Disposition: attachment; filename="audit-log-<date>.<csv or jsonl>"`, `Cache-Control: no-store`, `text/csv; charset=utf-8` or `application/jsonl; charset=utf-8`. Without `t` it takes an administrator's device token, `format` (required), `after` (answers the entries above that seq) and the list's filters, refused as the list refuses them; the web session is never accepted here (`401 web-session-refused`). A `HEAD` is refused `405` with `Allow: GET` and no body before anything else is read, so it neither looks up nor spends a ticket and writes no entry. With `t=<ticket>` the ticket alone decides the account, the filter and the format, and no other parameter is taken (`400 bad-request`); it is refused `404 not-found` once spent, after its 2 minutes, after a restart, once the session or token that asked for it has ended, or once its account is no longer an administrator or owes a second factor. CSV is a header row of the entry's keys, then one row per entry with `detail` as compact JSON; a cell beginning with `=`, `+`, `-`, `@`, a tab or a carriage return is prefixed with `'`, so a spreadsheet reads it as text. JSON Lines is one entry per line, then the trailer `{"last":seq}`: the last seq written, or `after` when none was, from which a script continues with `after`. With the log on, each export is recorded as `audit-exported` with its format and the names of the filters it used; of their values it keeps only `after`, the time bounds, a declared action, the kind and a share id the log names, never the text typed into the actor, address or share filter. One export runs at a time on a server: another while it runs → `429 audit-export-running` with `Retry-After: 10`, and a ticket presented then stays unspent. An export that fails after its first byte ends the connection without completing the response, so a cut file never arrives as a whole one; one that fails before it → `503 audit-log-unavailable`. A reader that takes nothing for 60 seconds is cut off. |

### What the audit log records

While it is on, the audit log records sign-ins and their refusals, administrators' changes,
what happens to shares, and every open and download of a share or a file, by whom. `actorKind`
is `user` (an account, by name), `visitor` (a request with no signed-in account: a public link, an inbox upload, a refused
sign-in; by address, the `User-Agent` cut to 200 bytes and the first 16 hex characters of a keyed
hash, HMAC under the server's own secret, of the visitor cookie or, without one, of the address
and browser string, which groups one browser's entries and cannot be turned back into the cookie),
`operator` (a command on the box), `system` (the server itself) or `directory` (a company login's
directory, by the login's name and, for an entry a SCIM request writes, that request's address: the provider's, or the administrator's for an activation). `via` says how the actor was known: `token`, `web-session`, `ai-app` (an [AI app's connection](#an-agent-connection)), `ticket`, `grant`, `link`,
`file-link`, `inbox`, `setup-link`, `scim` or `cli`. The `kind` filter names five groups of actions:
`security` (sign-ins, sign-outs, password and second-factor changes, elevation, and `audit-gap`),
`admin` (accounts, groups, company logins and their SCIM token minted or revoked, never the token itself, server settings, the audit log's own switch,
retention and exports), `directory` (a company login's directory moving its members), `share`
(shares created, edited, deleted, shared and given) and `access` (`share-opened`,
`file-viewed`, `file-downloaded`, `zip-downloaded`, `password-passed`, `password-wrong`,
`inbox-upload`, `live-relayed`, `visits-counted`).

- **An owner reading their own share writes nothing**: the server cannot tell a person's
  download from their app's sync. A person the share is shared with is named by account; anyone
  who reaches it by a public link, a share password or a file link is a visitor, even someone
  signed in to the web client in another tab, since the files address takes no session.
- **Reading and searching files** ([the routes](#reading-and-searching-files)) writes `file-viewed` for each
  file whose text is answered to anyone but the owner. A search that finds nothing writes nothing,
  and the words searched for are never kept.
- **One transfer is one entry**: every answer that sends the file's bytes (a `200`, or a `206` of
  any range) writes it, and a repeat by the same reader of the same file and action within 60
  seconds is a retry or a player's next range. Thumbnails, posters, gallery tiles, link-preview
  images, the cards a link unfurler gets and health checks write nothing; an unfurler's fetch of
  a card's video is an entry like any other read.
- **A visitor's reads are capped, and the rest counted**: a visitor's reads (`share-opened`,
  `file-viewed`, `file-downloaded`, `zip-downloaded`, `live-relayed`) are capped per rolling hour
  by their address, an IPv6 address by its /64, and for IPv6 by their /48 too. Each writes its
  first reads (600 for an address, 6,000 for a /48 over all its addresses); past them its first
  read of each share in the hour is still written, up to 2,000 more, a repeat of a share already
  written is counted against that share, and past the 2,000 every read is counted as unlisted. A
  read is written only when both write it. Once a minute each address and each /48 with reads
  counted writes one `visits-counted` entry: the address and browser string of the first read
  counted, and in `detail` how many reads, the first and the last, the address, /64 or /48, how
  many of each action, the reads of each share by id (only shares an entry from it already named)
  and the reads not listed with how many shares they were. An account's reads, a share password
  typed right or wrong, an inbox upload and every other entry are never capped. The counts are
  held in memory (16,384 addresses, 4,096 /48s and 65,536 holder-and-share pairs, about 41 MB at
  worst; past a bound the one seen longest ago is dropped, its count written, and starts again at
  zero), handed to the log in batches its queue holds (waiting at most 5 seconds in all at shutdown and
  when the log turns off; past that, what the queue cannot hold is written as an `audit-gap`),
  written before the log turns off and at shutdown, and a restart starts every count at zero.
- **Only four actions record a refusal**, each bounded (by the lockouts, or for a full inbox once a
  minute) so a stranger cannot flood the log: `sign-in-refused`, `step-up-refused`, `password-wrong` and an `inbox-upload` refused as
  `receive-full`. A right password for an account that is suspended, expired or has its sign-in off is
  `sign-in-refused` `no-access` with the reason `suspended` or `signed-off`, as a company sign-in records it. A 404 or a missing permission is not recorded.
- **No secret reaches an entry**: no password, code, token, cookie value, file-link key, ticket,
  query string or request body.
- **Nothing waits on the file**: entries queue in memory (4,096 or 4 MiB of security, administration and
  share entries, written every second; 8,192 or 4 MiB of access entries, written every 5 seconds and as soon as half full)
  and a full queue drops an entry. What was dropped, a pause for low disk space (under 512 MiB
  free, whatever the volume's size; on a disk of 4 GiB or more with the default reserve, uploads stop at 1 GiB free, before it; on a smaller disk, or with `HYPERDROP_DISK_RESERVE` set lower, the log can pause first) and a time the server
  was not running (its heartbeat older than
  two minutes at start) are written as `audit-gap` entries with their edges.
- **Entries are kept** `auditRetentionDays` days (365 by default) and deleted by age every hour,
  also while the log is off. A lowered retention takes effect 7 days after it was chosen; until
  then entries are deleted by the retention it lowers. No route deletes entries; to remove the record, turn the log off,
  stop the server and delete `audit.db`, `audit.db-wal`, `audit.db-shm` and, when present,
  `audit.db-gap` from the data directory.

### The web client

The server serves the web client, a separate product, at `/app` on the app origin: a signed
bundle of static files it installs into its data directory (`web/`).

From contract 1.15 the default on both new and upgraded volumes is the signed web client
included in the server binary. It requires no connection to a web release site. The separate
`webapp.updatePolicy` setting must explicitly read `automatic` to check independently. An absent,
unknown or unreadable setting selects `server`. The server binary's own update switch is unchanged.
The policy applies to Synology too. Opting in checks immediately, then every 15–20 minutes
with jitter, starting 30 seconds after a restart. Returning to `server` cancels pending downloads
and selects the bundled client immediately. Existing browser tabs use it on their next reload.

Administrators set `webUpdatePolicy` to `server` or `automatic` via `PATCH /api/server/settings`
with the usual confirmation. A server without a release source omits `webApp.updatePolicy` and
refuses opt-in with 409 `web-unavailable`. The bundled version is `webApp.bundledVersion`.
Source builds without a bundled client also omit the policy switch. On these builds the API
can still stop independent checks, but the manually installed client stays in place.
On a packaged server, `PUT /api/server/web` requires automatic mode and a signed compatible
release newer than the included build. Otherwise it returns 409 `web-bundle-pinned`.

A bundle's Ed25519 signature covers its version, build, contract, SHA-256 and size, and must be made
by a web release key. The install before the current one is kept; older ones are removed.

An administrator's switch, on unless turned off, decides whether `/app` serves it: `webApp` in
`GET /api/server/settings` and `PATCH /api/server/settings` (above). Turning it off signs every
web session out, and while it is off every web session is refused as an unknown one (`401`) and
the sign-in answers `403 web-off`. While no bundle is installed, or while the installed bundle's
contract is one this server no longer serves (after a server update, until a newer bundle is
fetched), the web session routes answer `503 web-unavailable`. In all three cases `/app` answers
the server's own page saying which (`503`). `DELETE /api/web/session` answers `204` whatever the
switch and the bundle say, so a session can always end. `GET /api/health`
reports `"web":true` while `/app` serves the web client.

| Call | Behaviour |
|---|---|
| `GET /app`, `GET /app/{path...}` | No auth. `/app` → `308` to `/app/`. A path naming a file of the bundle answers it (its `.gz` sibling, `Content-Encoding: gzip`, when the request accepts gzip); a path with no extension that names no file answers `index.html`, the client's router; anything else → `404`. `index.html` is `Cache-Control: no-store`, `assets/…` `immutable`. Every answer carries `Content-Security-Policy` (the page's own script and WebAssembly, no inline script or style, images and media also from `files.<domain>`), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin` and a `Permissions-Policy`. `GET` and `HEAD` only. |
| `PUT /api/server/web?version=V&build=N&contract=C` | Admin. The step-up rides the caller's own `currentPassword` and `totp` (headers `X-HyperDrop-Password` and `X-HyperDrop-TOTP` on the web route), required; a refusal the request would get anyway comes first and spends no code, except an archive that is not a plain tree, found while it is extracted after the step-up so nothing is written to disk before the caller is proven. Installs a bundle by hand, for a server that cannot reach the manifest: the body is the archive (`hyperdrop-web-<version>.tar.gz`, at most 64 MiB), `X-HyperDrop-Signature` its signature file's base64 and, from 1.20, optionally `X-HyperDrop-Signature-MLDSA` the base64 in its `.mldsa.sig` file. Verified exactly as a fetched bundle → `200 {"version","build"}`. A signature that does not verify for these parameters, a parameter that is malformed or an archive that is not a plain tree of files with `index.html` at its root → `400 web-bundle-invalid`; a policy conflict → `409 web-bundle-pinned`, a contract this server does not serve → `409 web-bundle-outside-window`; over 64 MiB → `413 body-too-large`; a server with no place to install it → `503 web-unavailable`. |

### The server's domain

| Call | Behaviour |
|---|---|
| `GET /api/domain` | Admin. `{"domain","ip"}`: the domain served (`""` for none) and the server's public IPv4 (`""` behind NAT or without a domain), the address a domain's `A` records must point at. Adds `certStatus` once certificate events were recorded: per name, `{"state":"pending"|"issued"|"failed","lastError","lastAttempt"}`, the CA's own error included. Behind NAT, adds `nat` (`direct`: the router holds the public address; `layered`: a second NAT above it; `cgnat`: carrier-grade NAT, where forwarding cannot work; `unknown`) and, once probed, `ports:{"https","http"}`, each `ok` (this server answered from outside), `taken` (something else answered), `closed` or `unknown`. |
| `PUT /api/domain` `{"domain","adopt","currentPassword","totp"}` | Admin. Moves the server onto a domain of the owner's: lowercase LDH labels, at least two (`400` otherwise). Without `adopt`, the server first resolves the name itself and refuses with `409` (no code) until its `A` records point at the server's public IP, which also spares the CA's failed-order limit, and with `409` when the server has no public IP. `adopt:true` skips that check (behind NAT the record points at the router, not at the server) and needs the step-up, since nothing then shows the name is the server's. Without `adopt`, the `currentPassword` and `totp` are required, and checked after the name is known to be valid and to point here. A `*.hyperdrop.link` name is refused (`400`): free names are connected through `PUT /api/ddns`. On success the domain is stored and certificate issuance starts in the background → `200`, the `GET` document. There is no route that removes the domain: a server always has one. The address the server leaves keeps forwarding to the new one ([§ Old addresses](#old-addresses)). |
| `DELETE /api/domain/forwards/{domain}` | Admin. *Since 1.10.* Stops forwarding from the server's old address → `200`, the `GET /api/domain` document as it is afterwards. An old domain of the owner's is unlisted and its certificate is no longer renewed; an old free name is first disconnected at the names service, which withdraws its DNS records and leaves the name in its owner's account. No step-up: it moves nothing the server serves. A domain the server does not forward from → `404 not-forwarding`; a free name the names service could not be reached to disconnect → `502 names-unreachable`, and it still forwards; the server's own storage failing answers the uncoded `500` every such failure does. |

Both `<domain>` and `files.<domain>` need an `A` record; the server orders one certificate covering
both.

### Old addresses

*Since 1.10.* After a domain change the address the server left keeps answering and forwards to
the new one, so links already sent keep opening and a device that was offline during the change
still follows. **One old address forwards at a time, the one the server last left**: leaving a
second address ends the first one's forwarding, and moving back swaps the two.

`GET /api/domain` adds `forwards` while there is one (absent otherwise): a list of one
`{"domain","kind","since","state","detail","certificate"}`. `kind` is `own` or `free`; `since` is
the Unix second the server left the address; `state` is `forwarding`, `waiting` or `failing`,
with `detail` saying why for the last two; `certificate` is the old domain's
`{"state","lastError","lastAttempt"}` when one was recorded. `certStatus` holds the current
names only.

- **An old free name** stays connected to this server, with the same machine token, until its
  owner connects it to another server or releases it in their HyperDrop account. Choosing it
  again (`PUT /api/ddns`) brings it back without a new approval.
- **An old domain of the owner's** forwards for as long as both of its `A` records point at the
  server. The server checks daily; when they do not, the entry is `waiting`, its certificate is
  no longer renewed, and it resumes by itself when the records return. A custom DDNS recipe
  that kept the domain's records current keeps running for it: it publishes the address the
  current domain points at whenever that moves, and every twelve hours. Stopping the forward,
  or a newer move, ends it; moving back to the old domain makes it the server's recipe
  again.
- **On an old host**, a `GET` for a page or a file link is answered `307` with `Cache-Control:
  no-store` to the same path on the current domain (or its `files.` origin), and sets no
  cookie; any other method there is `404`. The API answers in place, so `GET /api/health` on
  the old host reports the new `domain`, which is how a client still on it follows. A
  `/download/` request carrying an account's valid bearer token is served on the old `files.` host, for a client
  that has not followed yet. The redirect from any host that is not the current domain is
  temporary on purpose: a browser keeps a `308` forever, and an address can become current
  again.
- **Giving up a domain of your own gives up its links.** Whoever registers it next receives
  the requests of people still holding links under it, and can read the share ids and file-link
  keys in their paths. Stop forwarding, and replace the links that matter, before letting a
  domain lapse.

### Free names and custom DDNS

A server can hold a free `<name>.hyperdrop.link` address from HyperDrop's names service, or keep
an address of its own current through a **custom DDNS recipe**: HTTPS requests the server sends to
a DNS provider whenever its public IPv4 changes. Both run in the server's address updater.

| Call | Behaviour |
|---|---|
| `GET /api/ddns` | Admin. The free name: `{"configured","name","fqdn"}`, and once connected `lastUpdate` (Unix seconds), `lastIP`, `lastError`. While a connection waits for the owner's approval: `enrollment:{"approvalURL","expiresAt"}` and `lastClaimError`. No credential is ever answered. |
| `PUT /api/ddns` `{"name","replace","currentPassword"?,"totp"?}` | Admin. The caller's step-up is required. Starts (or retries) connecting a free name: 5 to 32 lowercase letters, digits and hyphens (`400` otherwise). The names service asks the owner to approve the connection in their HyperDrop account → `202` with the `GET` document carrying the `approvalURL`; once approved and the server is reachable, `200` and the server adopts the name. Another free name already held → `409 name-permanent`, before the step-up is verified (`replace:true` disconnects it first). A refusal the names service words itself is relayed with its own JSON body (`code`, `error`, and `retryAfter` or `approvalURL` where they apply) as `503`, or `429` when rate-limited. Otherwise: a name that is taken → `409`; refused → `422`; rate-limited → `429`; the service unreachable → `502`. |
| `DELETE /api/ddns?pendingName=<name>` `{"currentPassword"?,"totp"?}` | Admin. A step-up is required, except to cancel a pending name (`pendingName`) or to clear a name the server no longer serves. Disconnects this server from its free name and removes its DNS records → `200 {"configured":false}`; the name stays the owner's. `pendingName` cancels only that pending connection. A failure at the names service → `502`, the local credential kept for a retry. The server's current domain is not changed. |
| `GET /.well-known/hyperdrop-names` | No auth, on port 80 and 443. `{"challenge"}` while a connection waits for approval, so the names service can check it reaches this server; `404` otherwise. `Cache-Control: no-store`. |
| `GET /api/connectivity` | Admin. `{"serverID","status","hasCustomConfig","certStatus"}`: the address updater's state (`mode`, `domain`, the recipe's `provider`, `providerZone` and `recipeVersion`, the observed `publicIP`, check and attempt times, the last error, per-host DNS and HTTPS checks, recent events). Never a recipe's requests or secrets. |
| `PUT /api/connectivity` `{"config","currentPassword","totp"}` | Admin, step-up. Replaces the whole custom configuration: `mode` `custom` (the server sends the recipe's requests, 1 to 12 HTTPS requests to literal hosts, with up to 32 secrets of at most 8 KiB each, substituted into them) or `external` (something else keeps DNS current; the server only checks it). Its `domain` must be the server's current domain and not under `hyperdrop.link`. A recipe that asks for `allowPrivate` needs the operator's `HYPERDROP_DDNS_ALLOW_PRIVATE=1`. `provider`, `providerZone` and `recipeVersion` record which tool wrote the recipe; the server stores and echoes them and never acts on them. Any refusal → `400` (no code) naming what is wrong. → the `GET` document. |
| `POST /api/connectivity/check` | Admin. Runs a check now (respecting retry back-off; behind NAT, the reachability probe first), at most 45 seconds → the `GET` document. On a server with neither a free name nor a recipe it is the only address and hostname check the server makes (behind NAT the reachability probe also runs at boot, on a domain change and every 30 minutes): it asks the names service for the public IPv4 and checks both hostnames, schedules no retry (`nextAttempt` absent) and raises no alert. |
| `GET /api/ddns/available?name=<name>` | Admin. Asks the names service whether a free name is available and relays its JSON answer; a failure → `502`. |

The four connectivity routes answer `503 ddns-unavailable` on a server built without an address
updater. The recipe and the free name's token are kept in `<data>/ddns` (mode 0600) and never
leave the server except in the requests they exist for.

### Other routes

`GET /api/local-addresses`, `GET /api/downloads` and `POST /api/speedtest` are described in
[§ Your account](#your-account), [§ Editing a share](#editing-a-share) and
[§ Upload speed probe](#upload-speed-probe).

### Playing positions

| Route | Does |
|---|---|
| `POST /api/me/positions` `{"account"?,"places":[{"share","slug","size","committedMs","atMs","agoMs"}]}` | *Since 1.16.* Saves where the caller stopped in 1 to 100 videos or sounds, for every device of the account → `200 {"places":[{"share","slug","result"}]}` in the order sent. `size` and `committedMs` name the version of the file; `atMs` is the place, `0` for a file finished or started over; `agoMs` is how long ago the stop was made, so its time is the server's clock and not the device's. `result` is `kept`; `older`, when the account holds a newer stop in the file, which stays; `not-found`, for a share the caller may not open (the same as a missing one); or `busy`, for one to send again later. A caller may save in a share they view, and in one whose public page this request opens: its links on, not expired, its password already given in this browser. An inbox is its owner's alone. An account keeps its newest 500 places, each for 180 days. A save moves no `modifiedAt` and appears in no feed or log. `account` is the username the places belong to: a session signed in to another account by now → **409** `account-changed`, and nothing is saved. No places, more than 100, or a negative number → **400** `invalid`; more than 120 saves in a minute → **429** `rate-limited` with `Retry-After`. |
| `GET /api/me/positions/{share}/{slug}` `?size=&committedMs=&account=` | *Since 1.16.* The caller's place in the file → `200 {"account","atMs","agoMs"}`, `account` the caller's username, or `200 {"account"}` when they hold none in that version of it. A `committedMs` one millisecond off the one saved is the same version, since clients read one commit time to the millisecond by cutting or by rounding. A share they may not open → **404** `not-found`. `account` as for the save. `size` or `committedMs` missing or no number → **400** `invalid`. |

## AI apps (MCP)

Contract 1.10. The server is a remote [Model Context Protocol](https://modelcontextprotocol.io)
server at `https://<domain>/mcp`, for an AI app that runs in its vendor's cloud and so cannot run
the `hyperdrop mcp` program: Claude on a phone or on the web, and any other client of remote MCP.
The person adds that address to the AI app as a connector; the app signs in through OAuth 2.1 on
this server, which is its own authorization server, and then calls tools. The AI app's service
reaches the server from the internet, so the server needs a name with a certificate, reachable on
port 443.

`GET /api/health` answers `"aiApps":true` while the endpoint is on. An administrator turns it off
and on with `aiApps` in `PATCH /api/server/settings` (`GET` answers it while on); a server that
stores no choice has it on. Turning it off signs out every AI app on the server at once, in the
transaction that stores the switch, and no sign-in is minted or collected while it is off, so none
that raced it survives; while it is off every route of this section answers `403 agents-off` (`POST /oauth/token` in OAuth's
shape, `403 {"error":"access_denied"}`).

### An agent connection

An AI app's sign-in is an **agent connection**: a credential that starts `hd_a_`, which only
`/mcp` accepts. Every `/api` route answers it `401`, and `/mcp` answers a device's token or a web
session `401`. It is listed in [`GET /api/me/tokens`](#your-account) with `"kind":"agent"` and the
label `AI app · <name> (<host>)`, the name being the one the app registered and the host the one
it returns to; `DELETE /api/me/tokens/{id}` signs it out, and so does a password change, like any
device. It ends as a device token ends: never for one signed in with the password, no later than
the device that allowed it, and within 30 days while the account's company login limits its
sign-ins. There is no refresh token.

An agent connection acts as its account with two limits: it calls only the routes the tools below
are built on, and never an administrator's route, whatever the account's role (`403
agent-refused`). An account that owes a second factor is refused at the sign-in page (`403
two-factor-setup-required`), and a connection made before it owed one is refused as on every
route.

### Signing in an AI app

| Route | |
|---|---|
| `POST /mcp`, `POST /mcp/{key}` | The endpoint. Without a valid agent connection → `401 agent-sign-in-required` with `WWW-Authenticate: Bearer resource_metadata="<base>/.well-known/oauth-protected-resource/mcp[/<key>]", scope="hyperdrop"`, which is where an AI app starts. |
| `PUT /mcp/uploads`, `PUT /mcp/{key}/uploads` | Stage raw bytes using the same agent credential and the `HyperDrop-Upload` header from an MCP Files upload target. Returns `204` on success. Only a matching tool retry can publish the staged file. |
| `GET /mcp`, `GET /mcp/{key}`, `DELETE /mcp`, `DELETE /mcp/{key}` | `405`: the endpoint keeps no stream and no session. |
| `GET /.well-known/oauth-protected-resource`, `GET /.well-known/oauth-protected-resource/mcp`, `GET /.well-known/oauth-protected-resource/mcp/{key}` | RFC 9728. `{"resource","authorization_servers":["<base>"],"scopes_supported":["hyperdrop"],"bearer_methods_supported":["header"],"resource_name":"HyperDrop"}`; `resource` is the address exactly as the app was given it, key included. |
| `GET /.well-known/oauth-authorization-server` | RFC 8414: the endpoints below, `code` and `authorization_code` only, PKCE `S256` only, public clients only (`none`), and `authorization_response_iss_parameter_supported`. |
| `POST /oauth/register` `{"client_name","redirect_uris":[…]}` | RFC 7591, open. → `201 {"client_id","client_id_issued_at","client_name","redirect_uris","token_endpoint_auth_method":"none","grant_types":["authorization_code"],"response_types":["code"]}`. The server stores nothing: the client id is the registration itself, signed by this server. One to five redirect URIs, each `https`, `http` on the loopback (any port matches), or an app's own scheme, without a fragment; never an address of this server (its domain, any name under it, an old address it forwards, or the host the request reached), whose page could be an uploaded document that reads the code, and never a scheme that hands its address on to a web browser (`x-safari-https`, `googlechromes`, `microsoft-edge`, `intent` and the like); anything else → `400` with OAuth's `invalid_redirect_uri` or `invalid_client_metadata`. Other registration fields are ignored. |
| `GET /oauth/authorize?response_type=code&client_id=&redirect_uri=&code_challenge=&code_challenge_method=S256&state=&resource=` | The sign-in page, on the app origin, never framed. Every fault is answered on the page (`400`) and never redirected: an unknown client, a redirect URI it did not register or one of this server's addresses, a response type other than `code`, a missing S256 challenge and a foreign `resource`. A client registers with no account, so a redirect before the person has done anything would send a browser wherever a stranger asked. The page's Cancel returns `error=access_denied` to the redirect URI. `resource`, when sent, is the endpoint's address on this server. |
| `POST /oauth/approve` `{"client_id","redirect_uri","code_challenge","state","resource","allow":true}` or `{…,"username","password","totp"}` | The page's own call, refused from any other origin (`403 agent-sign-in-refused`). → `200 {"redirect"}`, the redirect URI with `code`, `state` and `iss`. With a password it is a sign-in like [login](#signing-in): the same refusals (`bad-credentials`, `totp-required`, `totp-invalid`, `account-disabled`, `sign-in-off`) and the same [lockouts](#lockouts-and-rate-limits). With `allow` the `resource` must carry a live connect key (below), else `410 agent-link-expired`. A request the page could not have made → `400 agent-sign-in-invalid`. |
| `POST /oauth/token` | Form-encoded `grant_type=authorization_code`, `code`, `client_id`, `redirect_uri`, `code_verifier`. → `200 {"access_token","token_type":"Bearer","scope":"hyperdrop"}`, `Cache-Control: no-store`. A code lasts 2 minutes and is spent by its first presentation, right or wrong; a failure is OAuth's `400 {"error":"invalid_grant"}` and leaves no connection behind. One account holds at most 8 live codes, and the server 1024 (`503 busy` past either). While AI apps are off, `403 {"error":"access_denied"}`. |

OAuth's own errors on `/oauth/register` and `/oauth/token` are `{"error","error_description"}`, as
its RFCs spell them, not this API's envelope.

### The connect address

A person who is already signed in to a HyperDrop app need not type a password into the AI app's
browser:

| Route | |
|---|---|
| `POST /api/me/agent-links` | Token, an app's device token only (a web session or an agent connection → `403 device-only`; a token that could not mint a [device link](#signing-in-a-phone-from-a-signed-in-device) is refused as there, and one signed in less than a day ago on an account without a second factor `403 device-too-new`, with no password step-up: it connects with the plain address). → `201 {"url","address","expiresAt"}`: `address` is `https://<domain>/mcp` and `url` is `https://<domain>/mcp/<key>`, the **connect address**, good for 15 minutes and one sign-in. At most 8 wait per account; a ninth ends the oldest. |

The person pastes `url` into the AI app as the connector's address. The sign-in page then names
the account and asks **Allow** alone. `/mcp/<key>` without an agent connection answers `401`
like `/mcp`, so the key opens no route; it is still a secret for its 15 minutes, because whoever
starts a sign-in with it and chooses Allow gets the connection. A connection made this way records the device that
made the address: it is listed with `method:"approved"` and `approvedBy`, signing that device out
signs the connection out, and the account's other devices are told
(`deviceSignedIn`, [§ Push notifications](#push-notifications)). After the key is spent or lapsed
the same address keeps working for the connection it made, and a new sign-in at it asks the
password.

### The protocol

Streamable HTTP, answered as one JSON body: no stream, no session id, no server-initiated message.
The server speaks MCP `2026-07-28` (stateless: `server/discover`, and the `MCP-Protocol-Version`,
`Mcp-Method` and `Mcp-Name` headers must repeat the body), and `2025-11-25`, `2025-06-18` and
`2025-03-26` (`initialize`, `ping`, and on the first of them JSON-RPC batches of up to 32). A
request names its revision in `MCP-Protocol-Version`; without the header it is `2025-03-26`, and a
revision the server does not speak → `400` with JSON-RPC `-32022` and the list it does. The
methods are `tools/list` and `tools/call`; there are no resources, prompts or sampling. A request
body is at most 6 MiB.

A tool's refusal is a result with `isError: true` whose text is the route's own message and code;
a tool's arguments are read strictly, so an argument a tool does not have is refused. No tool
takes or answers a password or a code: a share's password is set in a HyperDrop app (a tool may
remove one). No tool accepts a path on the person's device.

`replace_file_content` accepts UTF-8 `text` on every revision. On `2026-07-28`,
clients declaring `io.modelcontextprotocol/files` upload support may instead
supply `file` metadata and transfer the bytes in a separate HTTPS PUT. The
server accepts up to 4 MiB per replacement and 16 KiB of binary arguments.
To use [MCP Files](https://github.com/modelcontextprotocol/experimental-ext-file-uploads/blob/main/specification/draft/file-uploads.md),
check `server/discover` and advertise `{"io.modelcontextprotocol/files":{"upload":{}}}`
in client capability extensions on `tools/list` and `tools/call`. Use the exact
destination `path` from `show_share`. Supply `file` with `id`, `mimeType` and
`size` in bytes. Omit inline `data`. A zero-byte file needs no PUT.

For `input_required`, append the returned `/uploads` path to the MCP address.
Use the supplied headers and the same agent credential. After a successful PUT,
repeat the tool call with the same arguments and the returned `requestState`.
Uploads expire in two minutes or on restart. The server stages up to two files
per account and eight across the server. The retry checks Edit access and the
original file identifier and hash again before writing.

| Tool | Does |
|---|---|
| `server_status` | The account, its role, what it stores and its quota, and the names of every tool, with what to tell the person when the AI app lacks one. |
| `share_text` | Publishes text as a note (1 MB at most), or with `html` an HTML document as a page (4 MB at most). |
| `replace_file_content` | Replace one existing stored file at `id` and `path` with `text` or a negotiated `file` upload, with `base_sha256` only while the file is that version. Keeps links and sibling files. Requires Edit on a share received from someone else. Marked destructive. |
| `peek_files` | The first lines (600 bytes, at most 4096) of up to 20 files, named by `paths` or taken in path order from a folder, to learn what each is. |
| `search_files` | Finds literal text inside a share's text files: each place with its path, line, byte offset and surrounding words, how many matches each file holds and how many in all, with a `cursor` while files remain. |
| `read_file` | Part of a text file from a byte offset (a negative one from the end), 32 KiB, at most 128 KiB, with `next_offset` and the whole file's `sha256`. Binary files are refused. |
| `edit_file` | Replaces an exact piece of a stored text file up to 4 MiB, kept in its encoding and its line endings, once or with `replace_all` everywhere, and beside any change made to the file meanwhile. Keeps links and sibling files. Requires Edit on a share received from someone else. Marked destructive. |
| `edit_page` | Replaces the complete HTML of the stored entry or sole HTML file, up to 4 MiB, with `base_sha256` only while it is that version. Keeps assets and links. |
| `read_text` | A plain note's text, file name and `sha256`, up to 256 KiB. |
| `edit_text` | Replaces the whole plain note in place, up to 256 KiB, with `base_sha256` only while it is that version, preserving its file name, links and access settings. Requires Edit on a note shared with the caller. Marked destructive. |
| `list_shares` | The account's shares, by part of a name or by a link; with `shared_with_me`, the shares other people shared with it. |
| `show_share` | One share or inbox with its files. |
| `find_file` | Finds a share by share or direct file URL, or searches up to 2,000 shares by part of a file name. |
| `find_people`, `show_share_people` | Visible people and groups, or the recipients and rights visible on one share. |
| `share_with_people`, `change_share_person`, `unshare_with_people` | Grant, change or revoke access for named people and groups. |
| `change_share_owner` | Transfer a share the account owns to an exact username. An administrator's agent cannot transfer another account's share. |
| `edit_share` | Name, expiry, pin, link visibility, what the View link opens and password removal. `apply_in` delays expiry changes or password removal. `cancel` cancels pending changes. |
| `edit_shares`, `delete_shares` | Change expiry, pinning or links, remove passwords, or delete shares in bulk. Reports per-ID failures. |
| `delete_share`, `delete_file` | Delete for good. Marked destructive. |
| `duplicate_share` | A copy with its own links. |
| `file_link` | Makes or stops [direct file links](#direct-links-to-one-file) using `paths`, `slugs` or both. |
| `make_folder`, `remove_folder` | Create or remove an empty folder inside a share. |
| `move_file` | Moves or renames inside a share. |
| `create_inbox`, `list_inboxes`, `edit_inbox` | [Receive Inboxes](#receive-inboxes). |
| `list_server_folders`, `share_server_folder` | Browse and share an allowed server source for [linked shares](#linked-shares). |
| `add_server_folders`, `edit_server_folder` | Attach live or fixed sources, change selections, hide or show paths, or detach a source. |

`share_text` and `share_server_folder` accept `with` (1 to 50 users or groups with
`kind`, one of `id` or `name`, optional `level` and `can_share`) and `notify`. A
successful creation returns the share even if grants fail. Check `people.results`,
`people.not_added` and `people.error`. Named access and public links are independent.

## Push notifications

The server can tell a signed-in phone what happened while its app was not running. It never talks
to Apple or Google itself: it seals each notification to the device's own public key and posts
the ciphertext to a **push relay** (`HYPERDROP_PUSH_RELAY`, HyperDrop's relay by default), which
forwards it to the phone's push service without being able to read it. Push is on when
`GET /api/me/push` answers a non-empty `relay`. Delivery is best effort.

### Registering a device

The registration lives on the device's token row, so it goes with the token: signing out,
revoking the token from another device, a password change that signs other devices out and
deleting the account all remove it.

| Call | Behaviour |
|---|---|
| `GET /api/me/push` | *Compressed.* `{"relay","registered","tag","muted","mutable"}`. `relay` is `""` when push is off. `mutable` lists the kinds `PUT` takes in `muted` (`inboxReceived`, `accessRevoked`, `shareAdded`, `domain`, `serverUpdate`); a server that answers none (one before contract 1.9) takes `inboxReceived`, `accessRevoked`, `domain` and `serverUpdate` alone. A registration made with another relay than the server's current one is never used and reads as unregistered. The handle is never answered. |
| `PUT /api/me/push` `{"relay","handle","publicKey","tag","muted"}` | Registers the calling token (a later call replaces it) → `200 {"registered":true}`. `relay` must equal the server's own: the server compares it and never contacts any other relay. `handle` is the relay's handle for this device, 32 lowercase hex characters, and a capability: it is never logged or listed. `publicKey` is the device's X25519 public key, 32 bytes in standard base64. `tag` (up to 64 of `A-Za-z0-9._-`) is opaque to the server and echoed in every message, so the phone knows which account it is about. `muted` lists up to 16 kinds the device takes no push for, each one `GET` lists in `mutable`. Body at most 4 KiB. Push off → `409 push-off`; another relay → `409 relay-mismatch`; a malformed field → `400 invalid` naming it. |
| `DELETE /api/me/push` | Removes the calling token's registration → `204`. |
| `PUT /api/me/activity` `{"onConsole","idleSeconds"}` | A computer reports whether its owner is at it → `204`. `onConsole:true` with `idleSeconds` from 0 to under 120 marks the token in use as of that long ago, and records the span from then until now (a report starting within 2 minutes of the end of the token's newest span extends it); anything else clears the mark. A token keeps its newest 1,000 spans, each for 30 days after it ends, and they go with the token. Body at most 1 KiB. |
| `GET /api/me/presence` `?at=<unix>&at=<unix>…` | *Compressed; since 1.6.* Whose computer was in use at each asked time, in Unix seconds → `200 {"presence":[{"at","presence"}]}` in the order asked. `presence` is `self` when the calling token's own computer was in use, whatever the others did; `other` when it was not but another computer of the account was; `none` otherwise. A computer is a token whose `X-HyperDrop-Client` platform is `macos`, `windows` or `linux`, so a phone or a browser never counts, and a span counts from its start until 2 minutes after its end. One to 32 times; none, more, or a value that is not a whole number from 0 to 2³³ → `400 invalid`. |

### What is sent

| Kind | When | To |
|---|---|---|
| `inboxReceived` | A sender finished delivering files into one of the account's Receive Inboxes: none of their uploads still in flight and 3 seconds of quiet. Never for an inbox with `notify:false`, and never for files the owner's `seenAt` already covers. | The inbox's owner |
| `accessRevoked` | An administrator took away a server folder one of the account's linked shares served. | That account |
| `shareAdded` | A share was shared with the account by a grant made with Notify on (the account's first way to view it), or the account was made its owner, and the account still views (or owns) it when the push goes; within a day of it. Each one once. | That account |
| `domain` | The server's free name broke (unauthorized, silent or failing) or recovered. | Every administrator |
| `serverUpdate` | A server update reminder came due (a new release, or a failed install). Each reminder once. | Every administrator |
| `domainChanged` | The server's address changed (a committed change of its domain). Each change once. An administrator is told in the words of an alarm, every other account where the server is now; the message carries the two addresses (`from`, `to`). | Every account (before 1.10, every administrator) |
| `loginChecksFailing` | A company login's directory has not answered the membership recheck for a day. Each outage once. | Every administrator |
| `loginNeedsAddress` | A company login owes its provider the server's new redirect address. Each address once. | Every administrator |
| `loginTrustChanged` | A SAML login's daily metadata read took up other signing certificates or another sign-in address, never what an administrator saved. Each change once. | Every administrator |
| `auditFailing` | The audit log, on, has not recorded for 10 minutes (paused for low disk space, or its file cannot be written). Each stretch once. | Every administrator |
| `auditRetention` | An administrator lowered the audit log's retention, which takes effect 7 days later. Each lowering once. | Every administrator but the one who lowered it |
| `deviceSignedIn` | A device approved a new sign-in: a computer or browser a phone signed in, a phone added through a device link, or an app signed in through a company login by a typed code ([§ Signing an app in with a company login](#signing-an-app-in-with-a-company-login); approved by `a browser with a typed code`), at the moment it collects its token. Each one once. | Every registered device of the account except the new one |

Nothing is pushed for an account while one of its computers is in use: a token whose
`X-HyperDrop-Client` platform is `macos`, `windows` or `linux` marked activity within the last 2
minutes. That computer announces instead, and what was skipped is not pushed later. The
exceptions are `deviceSignedIn`, which is sent whatever any computer's activity, so a computer
signed in by someone else cannot silence the notice about itself, and `domainChanged`,
`loginChecksFailing`, `loginNeedsAddress`, `loginTrustChanged`, `auditFailing` and `auditRetention`, which no computer
in use silences; no device can mute
any of them (`muted` refuses them). A `shareAdded` for a share given is left to a computer in use
when it was given, which learns of it from the `notify` mark of `GET /api/shared-with-me/changes`,
provided its app last spoke contract 1.9 or newer (the version in its `X-HyperDrop-Client`,
compared by MAJOR.MINOR; an older app, or a version that does not read, never holds it back);
being made a share's owner carries no such mark and is pushed whatever the computers do. An app that does not know a kind shows the message's own title
and body. A suspended or
expired account is not pushed to. A device's muted kinds are never sent to it. The first
evaluation for an account only records what exists, so a newly registered phone is not told about
last month; a server back from a long absence (about four minutes without its heartbeat, as when a
previous release ran meanwhile) records everything and pushes nothing but a change of its address
or a SAML login's trust change made within those minutes, which is news rather than backlog, and a lowered audit-log retention
still waiting that was not yet told (each lowering is told once, whatever the absence). Each announcement is
recorded before it is sent and sent only once the record is durable, so a crash loses a
notification rather than repeating it. `shareAdded` is the exception: its owed notice is
recorded first, but it is dropped only after the relay has answered about every device, and
which devices were already told is kept in memory alone, so a crash or a restart between the
send and the drop sends it again. Both sends carry one collapse id, so a phone that receives it
twice shows one notification.

### The message

The plaintext is JSON:

```json
{"v":1,"kind":"inboxReceived","title":"Contracts","body":"Received 3 files",
 "thread":"inbox-4Gt8sQx2Lm","tag":"…","unseen":5,"ref":"4Gt8sQx2Lm"}
```

`thread` groups notifications (`inbox-<id>`, `revoked`, `shared`, `domain`, `domain-changed`,
`server-update`, `device-signed-in`); `unseen` is the account's unseen inbox files now (on an inbox
delivery; `0` otherwise); `ref` is the inbox or share a tap opens. A `shareAdded` message is titled
with the share's name and says `Anna shared “Q3 report” with you` or `Anna made you the owner of
“Q3 report”` (the display name of who acted, else the username), or, to someone who does not
see that person, `“Q3 report” was shared with you` or `You are now the owner of “Q3 report”`. A `deviceSignedIn` message also carries the
computer's `tokenId` (the token its Sign Out action revokes), `label`, `platform`, `approvedBy`,
`username` and `at` (RFC 3339); no other kind carries those keys. A `domainChanged` message
(*since 1.10*) also carries `from`, the address the server left (absent when it had none), and
`to`, the one it serves now; no other kind carries them. They are a hint, since the seal
authenticates no sender: a phone moves to `to` only after the server's own word, the old
address when it still answers, else `to` answering `GET /api/health` with the `serverID` the
phone recorded. Its title is "A device
signed in" and its body `"<label>" (<system>) signed in to <username>, approved by <approving
device>. If this wasn't you, sign it out.` The plaintext is at most 2,800 bytes (the body is cut
first, then the title). It is
sealed with HPKE in base mode (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, info
`HyperDrop push v1`; `core/pushseal`) to the registration's public key.

The server sends `POST <relay>/v1/push/send` with
`{"handle","ciphertext","collapseId"}`: `ciphertext` is standard base64 of `enc || ciphertext`,
and `collapseId` lets the phone's push service replace an older notification of the same thing
(`in-<24 hex>`, a SHA-256 of the inbox id, the sender and the first file, so the inbox's id, its
anonymous upload link, never travels in the clear; `rv-<time>`; `dm-<state>`; `su-<key>`;
`si-<24 hex>`, a SHA-256 of the computer's token id; `sa-<24 hex>`, an HMAC keyed from the server's
volume secret over the share's id, the recipient and the notice's kind, so the relay can neither
link two people told about one share nor check a share id against it). A send
has 10 seconds and follows no redirect. A `410` from the relay removes that handle from its token
row; any other failure keeps the registration and loses that one notification, logged with the
kind, the account and the relay's status, never the handle or the ciphertext.

**What the relay learns:** the handle (which device), the collapse id, the ciphertext's length,
when it was sent, and the sending server's address and version (`User-Agent: hyperdrop-server/<version>`). **What it never gets:** the plaintext (the title, the body, file names, the
inbox or share id), the account's name or the server's tokens.

## Public routes

The public routes take no account: the share's id (16 base58 characters, or 10 on an older share) and each file's UUIDv4
slug are the capability, and URLs never carry a file's name. Nothing distinguishes a share that
never existed from one that expired, was deleted, belongs to a suspended account, or is a Receive
Inbox: each is the same `404`.

### Two origins

Uploaded bytes are served only from `files.<domain>`; the server's own pages only from
`<domain>`.

| Origin | Routes |
|---|---|
| `files.<domain>` | `/view/…`, `/download/…`, `/zip/…`, `/site/…`, `/thumb/…`, `/access/…` |
| `<domain>` | `/share/{id}`, `/unlock/{id}`, `/receive/…`, `/`, `/join` and `/app…` |
| any host | `/api/…`, `/share/{id}/status`, `/card…`, `/favicon.ico`, `/icon.svg`, `/apple-touch-icon.png`, `/.well-known/hyperdrop-names`, and the not-found page |

A `GET` or `HEAD` on the wrong host (including the bare IP address) is answered `308` to the same
path on the right one; any other method gets a plain `404`. Links may therefore name either host:
a payload link on `<domain>` costs its recipient one `308`.

This split is a browser trust boundary, not tidiness. `/view` serves an uploaded `.html` or `.svg`
inline as a live page. On the page origin its script would be first-party: able to ride the access
cookies of every share the visitor has unlocked, and to draw a copy of the password form under the
real domain and certificate. No response header fixes that; a second origin does. An IP address or
a second port cannot be split that way, which is why a server requires a domain. The status poll
answers on both origins because the waiting page renders on the file origin and polls it with a
relative `fetch()`, which cannot follow a `308` across origins. Without a domain (development mode)
both origins are one, and the boundary is not there to test.

**Uploaded documents run sandboxed.** A file a browser would render as a document (`text/html`,
`application/xhtml+xml`, `image/svg+xml`, `text/xml`, `application/xml`, `text/xsl`, any `+xml`
type, and any type that does not parse) is served on `/view`, `/download` and `/site` with
`Content-Security-Policy: sandbox allow-scripts allow-forms allow-popups allow-modals
allow-downloads`. The page renders and runs its own script, in an opaque origin: it cannot read
another file of the file origin, through a frame, a canvas or a credentialed fetch. The sandbox never
includes `allow-same-origin` or `allow-popups-to-escape-sandbox`. In practice a shared website's
relative stylesheets, images, classic scripts and links between pages work; `fetch()` of its own
files, module scripts, local `@font-face` and `localStorage` do not.

**The server's own pages carry a page policy:** `Content-Security-Policy: default-src 'none';
script-src 'nonce-<nonce>'; style-src 'unsafe-inline'; img-src <served>; media-src <served>;
connect-src 'self'; base-uri 'none'; form-action <served>`, where `<served>` is `'self'
https://<domain> https://files.<domain>` (`'self'` alone without a domain). Script runs only from
an inline block carrying the response's nonce, minted per answer; a page that has no script (the
listing, the password form, the 404 and the rest) sends no `script-src` and runs none. So markup
that reached a page through an escaping mistake does not run. Pictures and media load only from
this server, and a form posts only to it. The password form, `/` and `/join` also refuse every
frame (`frame-ancestors 'none'` and `X-Frame-Options: DENY`), since a framed password form is what
clickjacking wants; the listing, the gallery and the Receive Inbox page can be embedded. Every
page, every payload response, the tiles and the poster carry `X-Robots-Tag: noindex`.

### The routes

| Route | Behaviour |
|---|---|
| `GET /share/{id}` | The View link. In order: the access gate (below); a link unfurler gets a preview card; while any file is still uploading, the whole-share waiting page; a gallery (`media`) renders the gallery; a share with an `entry` that resolves → `302` to `/site/{id}/<entry>`; a share of one file without `listing` → `302` to `/view/{id}/{slug}`; otherwise the listing of the share's root, or of one folder with `?dir=<relpath>` (an unknown folder → `404`). `?files=1` renders the listing whatever the share opens as. The listing names files as they were shared; its links use slugs and `/site` paths, and offers "Download all (.zip)" and, inside a folder, that folder's zip. *Compressed.* |
| `GET /view/{id}/{path...}` | `{path...}` is the file's slug. The file inline (`Content-Disposition: inline; filename=…`), its type from the name with a sniffing fallback. A file a browser does not render inline is served as an attachment instead, so a hand-built View link degrades into a download. Ranges and resumption (`Accept-Ranges: bytes`, `206`, `If-Range` against the ETag or the date); the ETag is the file's SHA-256. Text-like types negotiate `zstd` or `gzip` when the request has no `Range` (the ETag then gains a `-zstd`/`-gzip` suffix and `Content-Length` goes); PDFs, media and archives are never encoded. An inbox's file → `404`, even with a bearer. |
| `GET /download/{id}/{path...}` | `{path...}` is the file's slug. The same file as an attachment, byte for byte, with ranges; never content-encoded. Also accepts `Authorization: Bearer` with the **owner's** token, which passes the password gate (and is the one read of an inbox's files): the owner's own client can read bytes it has no password for. No cookie is set then. Here, on `/view` and on `/site`, a reader that takes no bytes for 60 seconds is dropped. |
| `GET /zip/{id}?dir=<relpath>` | The share (or one folder of it, entries rebased onto that folder) as a zip, store method, named after the share or the folder, entries sorted by path and stamped with their upload time. A share of stored files is one fixed archive and resumes: an exact `Content-Length` at every size, `Accept-Ranges: bytes`, a strong `ETag`, and one `Range` → `206` (`416` past the end; several ranges or an `If-Range` that is not the `ETag` get the whole archive). A file replaced under a running stream ends it. A share with a linked source streams without a length, `ETag` or ranges. Three zips stream per client address at a time, an IPv6 address by its /64. A browser's request (`Accept: text/html`, no `Range`) waits 15 seconds at most for its turn, then → `503` with `Retry-After: 30` and a page that reloads itself every 30 seconds; a resume or a program waits up to 5 minutes for the same `503`. The line holds a tenth of the memory limit at 64 KiB each, at least 64 places, 8 per address and a quarter per share; past it, that `503` at once. Four zips always run, and more start while CPU, memory, open files and the running zips' speed allow, the account with the fewest running first, then its share with the fewest. A stream past 10 minutes read under 256 KiB/s may yield to a waiter. A stream whose reader stops taking bytes for 60 seconds is dropped, and so is one read at less than 16 KiB/s on average over 30 seconds. While any file is pending, the waiting page instead. An unknown folder → `404`. |
| `GET /site/{id}/{path...}` | A file of the share by its **relative path** rather than its slug, so a folder of HTML works as a website: a page at `/view/{id}/{slug}` would resolve `href="style.css"` to nothing. Served exactly like `/view` (sandbox included). A directory serves its `index.html`, and a directory path without the trailing slash is `301`'d to it so relative links resolve. A path the share does not hold is `404`, which is also the traversal defence: matching is against the share's own list, so nothing else is addressable however it is spelled. A path that a chat client re-encoded (`%2524` for `%24`) is `301`'d to its canonical form. While a website's files are still uploading, the waiting page. |
| `GET /site/{id}` | `301` to `/site/{id}/`. |
| `GET /thumb/{id}/{slug}` | One gallery tile (`image/jpeg`). Gated like `/view`: a protected share asks for its password, and the tile is then `Cache-Control: private, no-cache`; an open share's is `no-cache`, with an `ETag` for a `304`. No tile → `404`. |
| `GET /share/{id}/status` | Upload progress for the waiting page: see [§ Early links](#early-links). |
| `POST /unlock/{id}` | The password form's target. Form fields `password`, `keep` (`1` when **This is my computer** is ticked, read from the body only) and `next` (where to go afterwards: an address of this share's own public routes, with no scheme, host, backslash, dot segment or control character, else `/share/{id}`, or `/receive/{id}` for an inbox). A correct password sets the access cookie and `303`s to `next` (through `GET /access/{id}` when the server has a domain, below); a wrong one renders the form again with `401`. A share with no password → `404`; a body over 64 KiB or not a form → `400`. |
| `GET /access/{id}?token=<t>&next=<address>` | The access hop, on `files.<domain>`, for browsers only. A correct password on the page origin (`POST /unlock/{id}`, or `?pw=` on a top-level navigation there) sets that origin's access cookie and `303`s here with a one-minute `token` signed for the cookie's kind; this route sets the files origin's own access cookie, of that kind, and `303`s onward to `next`, relative for a files-origin address and `https://<domain>…` for a page. A grant hop token ([the grant cookie](#the-access-gate)) sets the files origin's grant cookie with the page origin's session and expiry, whether or not the share has a password or its links are on, unless an access cookie of the request already opens the share. A token for another share, expired, tampered, issued under an older password, or an access cookie or site grant value sets nothing, and the `303` onward to `next` then meets that address's own gate: a files-origin navigation with no valid cookie goes through `GET /reaccess/{id}` (below), an address already flagged `hd_reaccess` gets the password form, and a page-origin address is admitted or refused by that origin's own cookie. `next` passes the same filter as `/unlock`'s, else `/share/{id}`. `Cache-Control: no-store`, `Referrer-Policy: no-referrer`. A Receive Inbox → `404`; a linked share with a revoked source → the unavailable page. Without a domain there is no hop. |
| `GET /reaccess/{id}?next=<address>` | On `<domain>`, for browsers only. A person's navigation on `files.<domain>` that no valid access cookie admits (no `pw`, no `hd_reaccess` flag) is sent here with `next` = the address it asked for. `next` must be one of this share's own files-origin addresses (else `/share/{id}`) and gains `hd_reaccess=1`. When the page origin's access cookie admits, the answer is the `303` a correct password gives, through `GET /access/{id}` with that cookie's kind, so the files origin gets a fresh copy; when its grant cookie opens the share, or a signed-in navigation's account views it (links off or not), the same `303` carries a grant hop token; otherwise the password form renders here. The files origin answers a flagged address with the password form, never another bounce. An open share `303`s to `next`. `Cache-Control: no-store`, `Referrer-Policy: no-referrer`. A Receive Inbox → `404`; a linked share with a revoked source → the unavailable page. |
| `GET /access/clear` | On `files.<domain>`: the files-origin half of a web sign-out, at the `accessClear` address `DELETE /api/web/session` answered. It clears only for that sign-out's pair: `t`, `<expiry>.<hex HMAC-SHA256>` over `access-clear|<nonce>|<expiry>|0`, valid one minute, and the `hd_clear` cookie holding that nonce (16 random bytes per sign-out). With the pair it clears every access cookie (`hd_<share id>`) the request carries there, with the attributes the hop set, and `hd_clear`; without it (no token, an expired, tampered or other-scope token, no cookie, another sign-out's token or cookie) it clears nothing. Either way a 1×1 `image/gif`, `Cache-Control: no-store`; it reads no share. A cross-site page cannot trigger the clear: anyone can get a token by signing out, but not put the nonce cookie in the visitor's browser. A host under the same registrable domain that can set cookies there can force it: another `*.hyperdrop.link` server (that zone is not a public suffix) can mint a pair through this server's sign-out, set `hd_clear` with `Domain=hyperdrop.link` and load the clear. The cost is only that the visitor unlocks the share again; the clear opens nothing. |
| `GET /f/{fileKey}`, `GET /f/{fileKey}/download` | A file link (contract 1.4), on `files.<domain>`: one file of one share, by the key [`POST /api/shares/{id}/file-links`](#direct-links-to-one-file) mints. View is served as `/view` serves (inline when a browser renders the type, the sandbox for documents), Download as `/download` does (an attachment, byte for byte, ranges), each named by the file's base name alone. No answer names the share, its other files or the file's folders, and every one carries `Referrer-Policy: no-referrer`. The share's expiry, owner, password and the owner's no-embed setting apply (an explicitly cross-site embed → `403` with no body); what the share opens as does not. No bearer bypass and no download ticket. Every refusal before the password (a bad key, a stopped key, an expired share, a suspended owner, a Receive Inbox) is the same not-found page, and so is a file the share no longer holds. |
| `GET /f/{fileKey}/status` | A file link's waiting-page poll: `{"complete":bool,"file":{"size","bytes","complete"[,"preparing"]}}`, `Cache-Control: no-store`, or `{"unavailable":true}` for a linked share whose source cannot be read. It takes the file link's cookie only, never `?pw=`: without it, `401`. Every refusal → a JSON `404`. |
| `POST /f/{fileKey}/unlock` | A file link's password form's target, on `files.<domain>`. Form fields `password`, `keep` (`1` for **This is my computer**, body only) and `next` (exactly `/f/{fileKey}` or `/f/{fileKey}/download`, else `/f/{fileKey}`). A correct password sets the link's own cookie `hdf_<fileKey>` (host-only, `Path=/f/<fileKey>`, `HttpOnly`, `SameSite=Lax`, 24 hours, or 400 days with `keep=1`, `<expiry>.<hex HMAC-SHA256>` over `file-link|<fileKey>|<unlocks>|<expiry>|<password generation>`, or `file-link-keep|…` when kept; it renews as the access cookie does, below) and the browser's unlocks cookie beside it (`__Host-hdu` over HTTPS, `hdu` over plain HTTP; host-only, `Path=/`, `HttpOnly`, `SameSite=Lax`, 400 days, 16 random bytes). `<unlocks>` is that cookie's value: the link's cookie opens it only beside the unlocks cookie it was signed under, so the web sign-out's clear of that one cookie ends every file link's unlock in the browser and `303`s to `next`; a wrong one renders the form again with `401`; the share-password lockout counts it. The share's `hd_<id>` never opens a file link and is never set by one, and `hdf_<fileKey>` opens nothing else. A share with no password `303`s to `next` while it holds the file. |
| `GET /receive/{id}`, `PUT /receive/{id}/files/{name}` | A Receive Inbox's upload page and its anonymous upload: [§ Receive Inboxes](#receive-inboxes). |
| `GET /login/{id}/start`, `GET /login/{id}/callback` | A company login's sign-in, on `<domain>` only: [§ Signing a browser in with a company login](#signing-a-browser-in-with-a-company-login). |
| `POST /login/{id}/acs`, `GET /login/{id}/metadata` | A SAML company login's ACS and service provider metadata, on `<domain>` only: [§ SAML](#saml). |
| `/scim/v2/...` | A company login's SCIM endpoint, on `<domain>` only and behind its SCIM token: [§ SCIM provisioning](#scim-provisioning). |
| `GET /model-viewer` | The 3D model viewer the page of a model frames (`GET /share/{id}?model=<slug>`, or `GET /share/{id}` of a share holding one model, in a browser tab): static, under `Content-Security-Policy: sandbox allow-scripts`. |
| `GET /card.png`, `GET /card-video.png` | The static preview images (1200×630): the brand card and a play tile. |
| `GET /card/{id}/poster.jpg` | The share's poster frame for link previews. Never for a password-protected share, a share whose poster's entry was deleted or hidden, or one with a revoked source (`404`). |
| `GET /favicon.ico`, `GET /icon.svg`, `GET /apple-touch-icon.png` | The tab icon and the 512 px app icon every page links (`<link rel="apple-touch-icon" sizes="512x512">`, which iOS takes for a home-screen icon and for the lock screen's artwork while a page plays sound): static, `Cache-Control: public, max-age=604800`, with an ETag. |
| `GET /{$}` (the bare `/`) and `GET /join` | The server's front page: a sentence saying files on this server are shared through the HyperDrop apps, with a link to them; `/join` also names the server's address and offers to open it in the app. An invite link is `/join#<code>`: the code rides in the URL fragment, which the browser never sends to the server, and the page's own script shows the sign-in it carries only when the code names this same server. Both link `/app/` ("Use HyperDrop in this browser") while it serves the [web client](#the-web-client). `no-store`, never framed. |
| `GET /app`, `GET /app/{path...}` | The [web client](#the-web-client). |
| `GET /` | Any other path: a not-found page (`404`). |

A request for an unknown share or file on the page and payload routes gets that not-found page;
the image routes, the status poll and the inbox upload answer a plain `404`.

### The access gate

Every public read of a share passes the same gate:

- **Links off** (1.8, the share's `linksOff`): decided after the share is known to exist and not
  to have expired (an expired share stays a `404`) and before the password, so a protected share
  never shows its form and a right password sets no cookie. Every page route, file links
  included, answers `503` with one page, "Public link temporarily disabled", that names nothing (no id,
  share name or file name), with `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, no
  link-preview card and no visit counted; the picture and status routes (`/thumb`, the card
  poster, both status polls) answer `404`. The token (or download ticket) of the owner or of
  someone the share is shared with still reads it on `/download`, and a **grant cookie** (below)
  reads it on every route of that share but the card poster; without one, the owner's `/view`
  and `/zip` get the page like anyone's. On a server serving the web client, a share's own
  page and its password form (never a file link's) add one line, "Shared with you in your team? Open it in
  HyperDrop", linking `https://<domain>/app/shared/<id>`.
- **No password**: served.
- **Password**: the request needs one of
  - a valid **access cookie** `hd_<id>` (below);
  - `?pw=<password>`, for clients without cookies: a match also sets the cookie (always the
    24-hour kind), and a browser's
    top-level navigation is answered `303` to the same address without `pw`, so the password leaves
    the address bar and history;
  - otherwise the server answers the share's own address with a self-contained **password form**
    (`200`; nothing of the file, listing or zip is sent) that posts to `POST /unlock/{id}`, with
    a **This is my computer** checkbox, unticked by default; a request with `Range` gets the form
    in a `401`.
  - or a valid **grant cookie** (below), which needs no password.
- Every response a protected share admits, and every one a grant cookie admits, carries
  `Cache-Control: private` (or something stricter), so no shared cache answers the next visitor.

**Share-password guessing** is counted per client address (an IPv6 address by its /64) and share,
across both `POST /unlock/{id}` and `?pw=` (a Receive Inbox's page included): 10 wrong guesses at
one share within an hour block that address from that share's password check for 1 hour, every
attempt meanwhile answered with a `429` page; a block that starts while the previous one is
remembered (for as long after its end as it lasted) lasts twice that one, up to 12 hours. The
address's other shares are unaffected, and a correct password forgets the address's guesses at that
share. Only a first-party guess counts on the address: no Fetch Metadata (the apps, curl, and
every browser on plain HTTP, which sends it only to HTTPS and localhost), or a top-level document
(`Sec-Fetch-Dest` absent or `document`) whose `Sec-Fetch-Site` is `none` (it stays `none` across
the redirect between the two origins), `same-origin`, or `same-site` with an `Origin` naming one of
the server's two hosts (a same-site request with no `Origin` does not count). A guess another
website makes the browser send (an `<img>`, a frame, a sandboxed `/site` page's fetch, a cross-site
navigation or form) is checked all the same and counts on a cross-site lane of the share's own, so it cannot pause the
share page. Each share also has a lane: after ten wrong first-party guesses at it from any addresses, it admits one guess per 30 seconds, and the rest get the
`429` page ("Password entry for this share is paused."; an address block reads "Password entry from
your address is paused."), an HTML page with no `code` and no `Retry-After` header. An hour without a
failure resets the lane, and a correct password keeps its count. Each IPv4 address or IPv6 /48 keeps one guess per share per hour past that wait. The counter is in memory; existing
access cookies keep working during a block.

**The access cookie** is `hd_<id>`, valued `<expiry Unix seconds>.<hex HMAC-SHA256>` over
`<id>|<expiry>|<password generation>`, keyed by the volume secret. `HttpOnly`, `SameSite=Lax`,
`Secure` under TLS or whenever a domain is set, `Path=/`, and no `Domain`: it is
host-only on the origin that set it, so no other host under the domain (a `www`, a blog, a CNAME to
another service on an apex domain) ever receives it. The page origin sets its copy on a correct
password and hands the files origin its own through `GET /access/{id}`; `?pw=` answered on the files
origin sets that origin's copy alone. It opens only the share it was issued for. The hop's token is
`<expiry>.<hex HMAC-SHA256>` over `access-hop|<id>|<expiry>|<password generation>` (`access-hop-keep|…`
for a kept unlock), valid one minute. The password generation moves on every password change or
removal, so cookies of both kinds issued under an old password stop working at once.

**The grant cookie** (contract 1.9) lets a person a share is shared with, signed
in to the web client, open the share's public pages with no password and whether or not its links
are on. It is an `hd_<id>` with the access cookie's attributes (so a web sign-out clears it on both
origins), valued `<session id>.<expiry Unix seconds>.<hex HMAC-SHA256>` over
`access-grant|<grant generation>|<id>|<expiry>|<password generation>|<session id>`: the session is
the web session that minted it, and the grant generation moves whenever the share's own grants
take access away. Losing access through a group, a suspension or losing sign-in moves no
generation: every request checks the cookie's session and the access rule. It lives 12 hours, or until that session's
own end (a public session's 30-minute idle limit included) when that comes first, and is never
renewed. Only the page origin mints it, for a live web session whose account views the share:
through `POST /api/shares/{id}/open`, and through a top-level navigation to `/share/{id}` or
`/reaccess/{id}` carrying the web session cookie with `Sec-Fetch-Site: none` or `same-origin`
(never `same-site`, never missing) that would otherwise get the links-off page or the password
form, answered `303` through `GET /access/{id}` with a **grant hop token**,
`<session id>.<cookie expiry>.<hop expiry>.<hex HMAC-SHA256>` over
`access-hop-grant|<grant generation>|<id>|<hop expiry>|<password generation>|<session id>|<cookie expiry>`,
valid one minute, which sets the files origin's copy with the same session and expiry. Minting
replaces any `hd_<id>` of that share in that browser, a still-valid password cookie included (one
for a share whose links are off); it is skipped only where an access cookie opens the share now. A
hop address replayed in another browser within its minute yields a cookie bound to the first
person's session, ending when that session ends or that person loses View. Every request that presents it is
checked against the present: the signature at the share's current generations, the session still
live (inside its limits, its account active, the web client on, no second factor owed), and that
account still viewing the share by the [rule every share route applies](#who-may-call-a-share-route).
Removing the person, or the group that gave them the share,
turning their sign-in off, changing the share's password, a sign-out, a revoke or the session's own
end ends both origins' copies for good on the next request, and so does a pause on sharing with
people for a grantee's (it moves the share's grant generation). The web client
turned off, the person's account suspended or expired, the share expired or its owner's account
inactive only stop them while that holds: a cookie still inside its lifetime opens again once it
no longer does. It opens one share and nothing else: never a
Receive Inbox, a file link or the card poster. `POST /unlock/{id}` on a share whose links are off
answers the links-off page whatever grant cookie it carries. A page of a share runs
sandboxed and its stylesheets, scripts and pictures carry no cookie, so for a share whose links
are off `/site` sends a request whose grant cookie holds to an address carrying a named site
grant (signed over its own message with the share's grant generation and the web session whose
cookie it came from, living 12 hours and never longer than the cookie) and serves the page's
subresources on that grant alone. It holds exactly while that session's grant cookie would, and
opens a finished non-page file's bytes only: a page on it, a file still uploading and an
unfurler's card request get the links-off page. With its links on, a page share without a
password opens as for anyone, and one with a password opens through the grant cookie and then
the site grant.

**How long it lives.** An unticked form unlock, and every `?pw=` unlock, sets a cookie that lives
24 hours; ticking **This is my computer** sets one that lives 400 days, the longest a browser keeps
a cookie. The kind is signed rather than stored: a kept cookie's HMAC is over
`access-keep|<id>|<expiry>|<password generation>`, so a cookie verifies only as the kind it was
issued as and an unticked one cannot be made kept. Every request the cookie admits re-issues it on
the origin that answered, with a fresh expiry of its own kind and the same attributes, once more
than an hour of its lifetime has passed, once per request, on an answer marked `private`; an embed
from another site (cross-site, or same-site without this server's page as its Referer) renews
nothing, and the status poll and the inbox upload only read it. Each origin renews its own copy, and
a files-origin navigation whose copy has lapsed goes through `GET /reaccess/{id}`, which restores it
from the page origin's. An
unscoped cookie with a 12-hour expiry verifies as an unticked one until
its own expiry. The share's
expiry, a password change or removal (scheduled or not) and deleting the share end both kinds.

**Which requests the cookie is honoured for.** Every upload is served from the one file origin,
so script in an uploaded page is same-origin with every other share's bytes, and the visitor's
cookies ride along on what it loads. On the file origin the cookie is therefore honoured only for
requests a person makes: no `Sec-Fetch-*` headers at all (curl, apps, older browsers),
`Sec-Fetch-Dest: document`, the media and plugin destinations (`image`, `video`, `audio`, `track`,
`embed`, `object`), and `Sec-Fetch-Dest: empty` with `Sec-Fetch-Mode: navigate` (what "Save link
as" sends), plus a `same-origin` `fetch()` of the status poll. Every other destination (frames,
scripts, styles, fonts, workers) and every other `fetch()` or XHR gets the password form instead.
On the app origin every request shape is honoured: nothing uploaded is ever served there.

**Protected websites.** A protected share's pages stay on their copyable `/site/{id}/{path}`
address (a visitor without the cookie gets the password form). Their stylesheets, scripts, fonts
and pictures arrive from the sandbox's opaque origin with no cookie and no `Referer`, so an
admitted page is `302`'d to `/site/{id}/<grant>/{path}`: the grant has the cookie's shape, signed
over its own message (so neither is accepted as the other), bound to the share and its password
generation, and valid 12 hours. A grant admits only subresource requests, and only for files that
are not documents (HTML, XHTML and XML go through the cookie gate even under a grant; SVG is a
picture); granted responses carry `Referrer-Policy: no-referrer`. A leaked granted address
therefore reaches the share's non-page files until it expires, never a page, the listing, `/view`,
`/download` or `/zip`. A password change revokes every grant with every cookie.

**Accounts that refuse embedding.** When the share owner's account has `noEmbed`, `/view`,
`/download` and `/site` answer with `Cross-Origin-Resource-Policy: same-origin` (`same-site` for
this server's own gallery page), and a request announcing itself as another site's embed
(`Sec-Fetch-Site: cross-site` with an image, media, frame or object destination) is answered `302`
to `/share/{id}` instead of the content. Direct opens, links from other sites and non-browser
clients are unaffected. A share that opens as a website is exempt on `/site`, since its pages run in
an opaque origin whose own assets look cross-site.

### Who visited

Every share counts its distinct visitors (`visitors` in the share view). The unit is a browser:
the share page, `/site/{id}`, the Receive Inbox page and the password form set `hd_visitor`, 16
random bytes as base64url, `HttpOnly`, `SameSite=Lax`, `Secure` under TLS, `Path=/`,
`Domain=<domain>`, for a year. It names the domain so a page view and the files-origin request it
leads to count as one visitor; it grants nothing, so a sibling host that receives it learns only a
random value. A request without a cookie of that shape counts once per address and
`User-Agent`. The rows hold `HMAC(volume secret, "cookie", token)` or `HMAC(volume secret, "ipua",
address, User-Agent)`, never the token or the address. Counted: a successful read of the share
page, `/view`, `/download`, `/site`, `/zip` and the inbox page. Not counted: the owner's own bearer
reads, an unfurler's card, a refusal, the waiting page, tiles, and a live share whose sharer is
offline. At most 100,000 visitors are recorded per share. Visits are written every 15 seconds and
at shutdown, without moving `modifiedAt`. The cookie carries **no authority**: no gate reads it.

### Link previews

When a pasted link is fetched by a known link unfurler (matched on its `User-Agent`: Telegram,
Slack, Discord, Facebook, Twitter, WhatsApp, LinkedIn, Skype, Apple, Signal, Mastodon, Bluesky,
Reddit, Pinterest, Iframely, Embedly and a few more), `/view`, `/download`, `/zip`, `/site` and
`/share` answer a small HTML page of Open Graph tags instead of the content, which also keeps a bot
from costing a full transfer. The card is metadata only, after the access gate:

| Share | Title | Description |
|---|---|---|
| One file | the file name | `PDF · 2.4 MB · Shared via HyperDrop` (an MP4 adds its duration from the container header) |
| Several files | the share's name, else `12 files` | `12 files · 340 MB · Shared via HyperDrop` |
| Password-protected | `Password-protected` | `Shared via HyperDrop` |
| Receive Inbox | its name | its note |
| Password-protected Receive Inbox | `Password-protected` | `Shared via HyperDrop` |

`og:image` is the brand card, the play tile for a share holding video, or the owner's poster frame
(`/card/{id}/poster.jpg`), never a frame for a protected share. A Receive Inbox, protected or not,
always carries the brand card and its `/receive/{id}` address, so its card says nothing about
what it has received. `og:url` is built from the server's
domain (or its IP address), not from the request's `Host` (which is used only when the server has
neither, in development mode).

**Playable video cards.** A single MP4 that has committed, is at most 20 MiB, belongs to an
unprotected stored share and is not a linked entry also gets `og:video` (its `/view` URL with
`?ogmedia=1`, so the unfurler's fetch with the same `User-Agent` gets the file instead of the card;
the parameter serves no other file),
its type and its dimensions, and plays inside the chat message. The unfurler downloads the clip
and keeps a copy on its own infrastructure, which outlives deleting the share: this is the one
place a preview carries content rather than metadata.

## The load guard

Any request except `GET /api/health` and `/.well-known/acme-challenge/` can answer **503** with `Retry-After: 30` and `Connection: close` when the server cannot afford it: on an `/api/` route `{"error":"…","code":"busy"}`, on any other a page that names nothing about what was asked for. A client treats it like a dropped connection and tries again later. It answers when:

- the machine is nearly out of memory (under a tenth of it free, and on a small machine under 96 MiB, or a quarter on one too small to have that), or the Go runtime is past 90% of its limit, while at least 64 requests are running, until memory is well clear of the line;
- the address (an IPv4 address, or an IPv6 /64) already has 128 requests running;
- the server already holds what its free memory pays for, at 128 KiB a request.

A held share watch (`GET /api/shares/watch`, signed in) is not a running request: once admitted it leaves both counts until it answers. Until then a request to a route that waits (the watch, a sharer's live-share poll) counts against its address under an allowance of its own, the same 128, so an office's apps coming back at once never take the places its uploads and pages run in. Watches have their own limits, 16 per account and, over the server, half the connections free memory pays for (below), never fewer than 256. Past either the watch answers `429 too-many-watchers`, never 503. A sharer's parked live-share poll is held the same way, two a share, within the same server-wide slots; past them it waits as a running request.

What free memory pays for, in requests and in connections, is refitted every minute and kept at the highest the server has read: free memory falls under the server's own load, and a limit that followed it down would refuse every new request while the ones already running held what it allowed. When other programs take the memory instead, the first point above (the machine nearly out of memory) is what refuses.

Connections are counted too. One address holds at most 256, or a quarter of what the server holds if that is less; past that the connection closes as it is accepted (behind a listed proxy, whose header names the address, at its first request). A connection holding a share watch leaves its address's count while the watch is held and returns to it when the watch answers, so an office's apps behind one address are bounded by their accounts' 16 rather than by the address. The server holds what free memory pays for at 64 KiB each: past that the oldest connection that has never sent anything closes to make room, and with none to close the new connection does. While memory is short, or connections are at 90% of that limit, keep-alive ends: each connection serves one request, and those idle for 5 seconds close, along with HTTP/1 connections whose client has taken nothing of a response for 5 seconds; an HTTP/2 stream whose client has taken nothing for 5 seconds is reset, and the connection's other streams go on.

One HTTP/2 connection carries at most 100 streams. A server behind a proxy that does not send the PROXY protocol sees every visitor as one address, so the 128 are shared: list the proxy (`HYPERDROP_TRUSTED_PROXIES`, [configuration](configuration.md)).

## Error codes

Every `code` the server answers. A refusal without a code is identified by its status alone. The
same store condition answers with the same status and code on every route that meets it.

| Code | Status | Meaning |
|---|---|---|
| `account-changed` | 409 | A request for playing positions names an account, and its session is another account's by now. Nothing is read or saved. |
| `account-disabled` | 403 | The account is suspended or past its expiry. The one `403` a client should treat as permanent for that account. |
| `agent-link-expired` | 410 | `POST /oauth/approve` with `allow`: the connect key is spent or ran out. The page reloads and asks the password. |
| `agent-refused` | 403 | An AI app's connection reached an administrator's route. |
| `agent-sign-in-invalid` | 400 | `POST /oauth/approve`: a client, redirect URI, challenge or resource the sign-in page could not have sent. |
| `agent-sign-in-refused` | 403 | `POST /oauth/approve` from another origin than the sign-in page's. |
| `agent-sign-in-required` | 401 | `/mcp` without a valid agent connection; the `WWW-Authenticate` header names where to sign in. |
| `agents-off` | 403 | AI apps are turned off on this server (`aiApps`). |
| `arch-mismatch` | 400 | `POST /api/server/update`: the build is for another architecture. |
| `audit-export-running` | 429 | `GET /api/audit/export` while another export of the audit log runs; `Retry-After: 10`. |
| `audit-log-off` | 409 | `PATCH /api/server/settings`: `auditRetentionDays` while the audit log is off and has no file, so there is nothing for it to keep. |
| `audit-log-unavailable` | 503 | `PATCH /api/server/settings`: the audit log's file could not be created or written when `auditLog` turned it on (the switch stays off), or the move did not finish within 10 seconds. The message says which: a move that began goes on and is made once the file answers; a move that never began, because another change of the switch was still being made, changed nothing and is to be sent again. Read the settings again to learn where the switch stands. Also a read of the audit log (`GET /api/audit`, `GET /api/audit/export`) when its file cannot be read. |
| `backup-failed` | 500 | `POST /api/server/update`: the database backup taken before an update failed; nothing was staged. |
| `bad-body` | 400 | An upload body that arrived whole and does not decode: a corrupt `zstd` stream, one that ends inside a frame, or a batch's tar stream that ends inside an entry. |
| `bad-credentials` | 401 | Sign-in: wrong username or password (one answer for both). |
| `bad-display-name` | 400 | An account's `displayName` longer than 120 characters. |
| `bad-name` | 400 | A username outside 3-32 of `a-z 0-9 . _ -`. |
| `bad-request` | 400 | `GET /api/admin/log`, `GET /api/downloads`, `GET /api/audit` or `GET /api/audit/export` parameters out of range, given twice or not taken by the route, or an app's [company sign-in](#signing-an-app-in-with-a-company-login) naming a `return` that is missing or does not hold. |
| `bad-role` | 400 | A role other than `admin` or `user`. |
| `bad-signature` | 400 | `POST /api/server/update`: the signature is not base64 or does not verify for this binary, architecture and version. |
| `bad-source` | 400 | A linked-share path that is malformed or hidden, two sources with one name, `source` and `sources` together, or a folder where a file is wanted. |
| `body-incomplete` | 408 | An upload body that stopped arriving: it stalled past the server's limits, or its connection ended before it was whole. |
| `body-too-large` | 413 | The request body passes the route's cap. |
| `browser-sign-in-expired` | 410 | An app's [company sign-in](#signing-an-app-in-with-a-company-login) request that is unknown, lapsed, denied, cancelled, spent or ended by a wrong proof or code, polled with a wrong poll secret, or whose login can no longer sign anyone in, or a typed-code request while the administrator's switch is off: the app says the sign-in ended and starts again. The confirm page answers it for a request that is gone, after a restart too, and says the app's sign-in ran out. |
| `builtin-group` | 409 | `PATCH /api/groups/{id}` renaming the Everyone group, `DELETE /api/groups/{id}` of it or `DELETE /api/groups/{id}/members/{name}` from it; or the Everyone group asked to follow a company login's user group ("The Everyone group can't follow a user group."). |
| `busy` | 503 | A `zstd` upload that waited 20 seconds for one of the server's eight decoder slots (`Retry-After: 2`, resend it), a file search while the account runs one or the server runs two (`Retry-After: 5`), or [the load guard](#the-load-guard) refused the request (`Retry-After: 30`). |
| `client-outdated` | 409 | The client named in `X-HyperDrop-Client` is too old for this server. |
| `client-required` | 400 | A request of the computer sign-in by phone (any of its routes) or of an app's company sign-in without an `X-HyperDrop-Client` header naming a version and a system; `403` for an app's company sign-in asked by a browser or the web client. |
| `closed` | 403 | Upload into a Receive Inbox that is closed. |
| `code-sign-in-off` | 403 | An app asked for a [company sign-in](#signing-an-app-in-with-a-company-login) confirmed by a typed code while the administrator's `codeSignIn` switch is off. |
| `conflict` | 409 | A write lost a race with another (the inbox closed while the upload ran, say, or a group's link to a user group changed while it synced: "This group no longer follows that user group."; a follow or Sync now while that group is syncing; Sync now of a group that follows nothing), or a publish's commit is still landing: staging into it, committing or aborting it, or moving a path it names. |
| `copy-in-progress` | 409 | A duplicate is still copying: deleting its original (alone or in a bulk delete), or deleting, moving, uploading or replacing a file of the original or of the copy, or opening a publish on either. The copy itself can still be deleted. |
| `ddns-unavailable` | 503 | The server runs no address updater, so the connectivity routes do not exist on it. |
| `desktop-sign-in-admin` | 403 | A computer's sign-in by phone for an administrator's account, refused at the claim and at the mint. |
| `desktop-sign-in-attempts` | 429 | A phone-first expect (contract 1.6) from an account holding 8 sign-in codes it burned that are still burned: it waits until they are forgotten. |
| `desktop-sign-in-expired` | 410 | A computer's sign-in request that is unknown, lapsed, burned, denied, spent or another account's: the computer asks for a new code. |
| `desktop-sign-in-limit` | 429 | The approving device already signed in 3 computers in the last 24 hours. |
| `desktop-sign-in-off` | 403 | An administrator turned signing computers in by phone off on this server. |
| `desktop-sign-in-refused` | 403 | A computer's sign-in request from a browser or the web client, or an approval (of a computer, a browser or a device link) by a device a phone signed in. |
| `device-link-invalid` | 404 | A device link that is unknown, expired, burned, spent, another device's, or in the wrong state. |
| `device-link-wrong-number` | 409 | The approving number does not match the phone's; the link is burned. |
| `device-only` | 403 | `POST /api/me/agent-links` by a web session or an agent connection. |
| `device-too-new` | 403 | A token younger than 24 hours tried to sign another device out; or, on an account without a second factor, to make an AI app's connect address, or to mint a device link or claim or expect a browser's or a computer's sign-in without `currentPassword`. |
| `display-name-fixed` | 409 | A non-empty `displayName` sent for an account whose company login supplies a non-empty name. |
| `duplicate-unsupported` | 409 | `POST /api/shares/{id}/duplicate` on a Receive Inbox or a live share. |
| `file-pending` | 409 | A download ticket, or a text share's text, asked for a file that is still uploading. |
| `group-exists` | 409 | `POST /api/groups` or `PATCH /api/groups/{id}` with a name another group holds, ignoring case (`Everyone` is always held). |
| `handoff-invalid` | 401 | `POST /api/web/session/handoff` with a code that is unknown, expired, already spent, or whose device has signed out since (contract 1.12). |
| `identity-taken` | 409 | The company login's person is already bound to another account, or the account to another person at that login: "That <login> account is already connected to another HyperDrop account." Arrives on the account page as `?login=identity-taken`. |
| `into-itself` | 400 | A move into the moved folder itself. |
| `invalid` | 400 | `PUT /api/me/push`, `PATCH /api/server/settings` or `POST /api/audit/export-ticket`: a field is malformed (the message names it). A company login's details the provider refuses, or pasted details that reach another workspace than when pasted. A non-administrator's connect without `dropPassword:true`; a link without a `provider` or `subject`. `GET /api/me/presence`: no `at`, more than 32, or one that is not a time. The confirm page of an [app's company sign-in](#signing-an-app-in-with-a-company-login): no `approve`, or a typed-code request's yes without its code or with another (the message says which). The people routes: a grantee's `kind` other than `user` or `group`, an add of no entries or more than 50, a body field the route does not name, a picker search over 64 characters, a history `limit` outside 1-100 or a `before` that is not a page's `next` ([§ Sharing with people](#sharing-with-people)). |
| `invite-invalid` | 404 | An invite that is unknown, spent or expired. |
| `invite-needs-code` | 403 | An invite for an account with a second factor: sign in with the password and a code. |
| `last-admin` | 409 | The change would leave the server without an active, or a never-expiring, administrator. |
| `linked-filter-too-big` | 413 | A linked share's filters would hold more than 20,000 paths. |
| `live-share-ended` | 404 | Resuming a live share that ended or is not the caller's. |
| `live-share-resume-mismatch` | 409 | Resuming a live share with a manifest that differs. |
| `locked-out` | 429 | Too many wrong passwords or codes from this address, a wait on an account's lane, or too many correct passwords on one account; `Retry-After` says when to try again. |
| `login-expired` | 410 | A company login's sign-in that is unknown, past its 10 minutes or already used: start again. Arrives on the sign-in page as `?login=login-expired`. A company login's paste link that is unknown, spent or past its 7 days. A test sign-in whose pending credentials were saved again after it started, even with the same values. |
| `login-mismatch` | 400 | A company login's callback that does not belong to the sign-in this browser started: another state, another login, a `same-origin` request, or a proof that does not hold. Arrives on the sign-in page as `?login=`. |
| `manifest-too-big` | 413 | A creation manifest over 10,000 files (100,000 for a live share). |
| `match-first` | 409 | A company login's auto-create turned on while accounts of the Everyone group are not matched to their people yet: match them, or skip the step with `"matchDone":true`. |
| `name-permanent` | 409 | `PUT /api/ddns`: another free name is connected; disconnect it first or send `replace`. |
| `names-unreachable` | 502 | `DELETE /api/domain/forwards/{domain}`: the old free name could not be disconnected at the names service, so it still forwards. Try again. |
| `no-access` | 403 | A person a company login vouched for has no way in: not picked with auto-create off (`reason` `not-picked`), the account suspended or expired (`suspended`), its sign-in off (`signed-off`), or no longer bound to them (no reason). Saying yes to an [app's sign-in](#signing-an-app-in-with-a-company-login): no longer a member of the company (`not-a-member`), or an administrator approving a typed code (`admin-needs-password`). A `reason` this list does not name is shown by its message. |
| `no-expected-sign-in` | 404 | A computer arriving to sign in phone first (contract 1.6) that this server cannot match: no live request expects its key, or its proof does not verify. One answer for every reason, counted on the sign-in lockout. |
| `no-pictures` | 400 | `media:true` on a share with nothing a gallery shows. |
| `no-space` | 507 | The write would dip into the server's free-disk reserve, the disk is full, or only 5% of the filesystem's inodes are left. |
| `no-such-publish` | 404 | The publish a route names is not open on that share: committed, aborted, swept, never opened, or the share is an inbox; or the caller neither opened it nor owns the share. |
| `no-user-groups` | 409 | `PATCH /api/groups/{id}` following a user group where the company login has none to offer: `"unavailable":"plan"` (the plan has no user groups) or `"scope"` (the app was installed without `usergroups:read`; install it again). |
| `not-a-member` | 403 | The company login's directory does not call the person a member: a guest, deactivated, invited, or in another workspace. |
| `not-a-server-binary` | 400 | `POST /api/server/update`: the body is not a Linux executable. |
| `not-a-source` | 400 | A `linked` edit names a source the share does not have. |
| `not-a-page` | 400 | `POST /api/shares/{id}/preview-ticket` with `page: true`: the file is not HTML, or it is in a Receive Inbox. |
| `not-allowed` | 403 | A share the caller views through a grant without the right the route names, a route only its owner may call included ([§ Who may call a share route](#who-may-call-a-share-route)). `409` for a grant asked on a Receive Inbox; for `POST /api/shares/{id}/owner` on a share that shows a server folder the new owner may not use or, for a caller who is no administrator, one taken away from them; and for a change of the members of a group that follows a company login's user group (`PUT` or `DELETE /api/groups/{id}/members/{name}`, or `groups` on `POST /api/users` and `PATCH /api/users/{name}`), or such a group named as a default group; the hand edit's message names the login: "This group follows a user group in <label>; change its members there.". Each 409 names its reason in its message. |
| `not-empty` | 409 | Deleting a folder that still holds files. |
| `not-forwarding` | 404 | `DELETE /api/domain/forwards/{domain}`: the server does not forward from that domain. |
| `not-found` | 404 | The share (or the file, folder, token, tile or poster the route names) does not exist for this account. An audit export ticket that is spent, expired or no longer honoured. To a client mid-upload, the share was deleted or expired meanwhile. An unknown company login, or an unlink of an account not bound at the login. A grant a change or removal names that does not exist or whose person or group the caller does not see, one answer for both ([§ Sharing with people](#sharing-with-people)). |
| `not-gallery-playable` | 400 | `media:true` on a share holding a file browsers cannot play. |
| `not-text-share` | 409 | `GET /api/shares/{id}/text` on a share that is not a text share. |
| `other-person` | 409 | A company login's test sign-in (`POST /api/login-providers/{id}/test`) signed in as another person than the one the administrator's account is bound to at that login; the pending credentials stay pending. Arrives on the logins page as `?login=other-person`. |
| `password-too-long` | 400 | A chosen password, a share's included, over 72 bytes. |
| `password-too-short` | 400 | A chosen password, a share's included, under 8 bytes. |
| `path-taken` | 400 | A file or folder already stands at the destination, or a linked source lists that name. |
| `pending-changed` | 409 | A company login's test (`POST /api/login-providers/{id}/test`) naming a save (`pending`) that another save or a paste has replaced in the pending slot since the page read the login; nothing is started and the step-up is not counted. Read the login again and check what waits before testing it. |
| `provider-bound` | 409 | The account signs in through a company login, so a password, an invite, a promotion without a password or a demotion with one is refused. |
| `provider-exists` | 409 | A second company login created while one exists. |
| `provider-in-use` | 409 | A company login deleted while accounts are bound to it. |
| `provider-not-ready` | 409 | The company login cannot take a sign-in now: off, without verified credentials, owing its provider a new redirect address, or the server serving no domain or no web client. A setup route the server cannot host names what is missing in `"reason"`: `domain` or `web`. |
| `provider-unavailable` | 503 | The company login's provider did not answer in time, or answered something unreadable. At an app's sign-in yes, the membership check got no answer: try again. |
| `publish-conflict` | 409 | An atomic publish's commit whose `base` hash no longer matches, or whose `delete` path is not a stored file; the answer lists the paths under `conflicts` and nothing changed. |
| `publish-inbox` | 409 | `POST /api/shares/{id}/publishes` on a Receive Inbox. |
| `publish-incomplete` | 409 | An atomic publish's commit naming a path with no finished staged upload; the answer lists them under `missing` and nothing changed. |
| `publish-limit` | 409 | `POST /api/shares/{id}/publishes` while the caller already holds 8 open publishes they opened, or a staged upload of a new path into a publish already holding 20,000. |
| `push-off` | 409 | Push notifications are off on this server. |
| `quota` | 507 | The write would pass the owner's storage quota or its file count (one file per 4 KiB of quota, at least 1,000). |
| `quota-required` | 400 | Creating a `user` account without `quotaBytes`. |
| `rate-limited` | 429 | The share-creation rate limit, no free slot for an anonymous inbox upload, or a picked person sent the sign-in link again within a minute; `Retry-After` says when. |
| `receive` | 409 | A Receive Inbox's files cannot be moved and it holds no folders. |
| `receive-full` | 413 | A Receive Inbox's byte or file cap is reached, or a name was taken too many times. |
| `relay-mismatch` | 409 | A push registration names another relay than the server's. |
| `revokes-shares` | 409 | The account edit would revoke linked shares; the body lists them under `shares`. Send again with `confirmRevoke`. |
| `self-target` | 403 | An administrator aimed a demotion, suspension, expiry, sign-in off or deletion at their own account. |
| `self-update-unavailable` | 409 | This server cannot install updates on its own, so the switch does not apply. |
| `server-outdated` | 409 | The client named in `X-HyperDrop-Client` is too new for this server: an administrator updates it. |
| `share-busy` | 409 | `POST /api/shares/{id}/duplicate` on a share with a file still uploading, a publish open, or that is itself still copying; `POST /api/shares/{id}/owner` on a share with an upload, a publish or a copy in progress; an upload, publish or reservation into a share while its owner changes, or in the name of the owner it had. |
| `share-incomplete` | 409, 400 | Moving a file that is still uploading (`409`); `media:true` while files are uploading (`400`). |
| `share-linked` | 409 | Deleting or moving an entry a linked source serves. |
| `sharing-paused` | 409 | A grant added or widened while an administrator has paused sharing with people. |
| `sign-in-off` | 409 | A password, a reset or an invite for an account whose sign-in an administrator turned off: turn it back on first (`PATCH /api/users/{name}` `"signInOff":false`). |
| `source-exclusive` | 400 | A linked source on a Receive Inbox. |
| `source-forbidden` | 403 | A linked-share path outside what the caller may share; `?all=1` from a non-administrator. |
| `source-missing` | 404 | A linked-share path that resolves to nothing, or the owner's download of a share whose source cannot be read. |
| `source-revoked` | 409 | Fixing a source the owner's access no longer covers, or duplicating a share that links one. |
| `source-too-big-to-fix` | 400 | Fixing a source whose walk passes 10,000 entries. |
| `speedtest-busy` | 429 | Another upload probe is running. |
| `step-up-required` | 403 | The call needs the caller's current password (and code). |
| `tenant-mismatch` | 409 | A company login's credentials for another workspace than the one the accounts bound to it belong to; refused before the step-up. |
| `text-not-utf8` | 409 | `GET /api/shares/{id}/text`: the text share's file is not UTF-8. |
| `text-share` | 409 | A text share takes no second file, delete, folder, move, page, gallery, listing or server folder. |
| `text-too-large` | 413 | `GET /api/shares/{id}/text`: the text share's file is over 256 KiB. |
| `thumb-too-large` | 413 | A gallery tile over max(its file's size, 64 KiB), or over 512 KiB. |
| `too-many-devices` | 409 | A computer's sign-in by phone, or an app's company sign-in, for an account signed in on as many devices as it may be; no device is signed out to make room. |
| `too-many-handoffs` | 429 | `POST /api/web/handoff`: the account holds 8 live codes, or the server 1,024; `Retry-After: 5` (contract 1.12). |
| `too-many-folders` | 400 | A share already holds 1,000 folder records. |
| `too-many-live-shares` | 429 | The account already runs 3 live shares. |
| `too-many-tickets` | 429 | `POST /api/shares/{id}/download-ticket`: the account holds 64 live download tickets, or the server 4,096; `POST /api/shares/{id}/preview-ticket`: the server holds 4,096; `POST /api/audit/export-ticket`: the account holds 8 live export tickets, or the server 256; `Retry-After: 5`. |
| `too-many-watchers` | 429 | Too many parked watch requests for the account or the server; `Retry-After: 5`. |
| `totp-already-on` | 409 | Starting an enrolment while a second factor is confirmed. |
| `totp-invalid` | 401 | A wrong, replayed or unknown code. |
| `totp-not-pending` | 409 | Confirming with no enrolment started. |
| `totp-off` | 409 | New recovery codes for an account with no second factor. |
| `totp-required` | 401 | The password was right and the account has a second factor: ask for a code and call again. An app's [company sign-in](#signing-an-app-in-with-a-company-login) poll for an account whose second factor was not passed in the browser (one enrolled after the yes): the request is spent, start again. |
| `totp-self-reset` | 403 | An administrator aimed the second-factor reset at their own account. |
| `totp-setup-required` | 403 | `POST /api/server/update` needs the caller to have a second factor. |
| `two-factor-required` | 409 | The account must keep its second factor (it is an admin, or `requireTwoFactor` is on), so `DELETE /api/me/totp` is refused. |
| `two-factor-setup-required` | 403 | An account that owes a second factor (an administrator with none confirmed, or any account without one that signed in after an administrator turned `requireTwoFactor` on, except one that is not an administrator and signs in with a company login alone) called a route outside sign-in, enrolment, its own sign-ins and devices, the reads an app draws itself from, and the first free-name claim: enrol first. `GET /api/me` answers `"twoFactorRequired":true` for such an account. |
| `unsigned-binary` | 400 | `POST /api/server/update` without a signature. |
| `update-failed` | 502 | `POST /api/server/update/latest`: the release manifest or the newest release could not be fetched or did not verify; the server log has the cause. |
| `update-in-progress` | 409 | `POST /api/server/update/latest`: a release is already staged and waiting for the installer. |
| `update-unsupported` | 501 | This install cannot be updated over the API (no root updater), or cannot install a release itself (`POST /api/server/update/latest`): update it the way it was installed. |
| `use-change-password` | 403 | A web session set its own account's password through `PATCH /api/users/{name}`: use `PATCH /api/me/password`. |
| `user-exists` | 409 | The username is taken. |
| `user-has-shares` | 409 | The account still owns a share after the delete pass. |
| `user-not-found` | 404 | No such account. |
| `web-bundle-pinned` | 409 | This installation conflicts with the server’s web policy or bundled version. |
| `web-bundle-invalid` | 400 | `PUT /api/server/web`: the signature does not verify for the version, build and contract named, a parameter is malformed, or the archive is not a web bundle. |
| `web-bundle-outside-window` | 409 | `PUT /api/server/web`: the bundle speaks a contract this server does not serve. |
| `web-elevation-required` | 403 | An admin write, or a read of the audit log, from a web session that is not elevated: `POST /api/web/session/elevate`, then send it again. |
| `web-off` | 403 | The web client is turned off on this server. |
| `web-session-only` | 400 | A web session route called with a bearer token. |
| `web-session-refused` | 403, 401 | A web sign-in or phone sign-in request from another host or origin, or without the web client header (`403`); a web session on a route that does not take one (`401`). |
| `web-sign-in-expired` | 410 | A phone sign-in request that is unknown, lapsed, burned, denied, spent or another device's: the browser asks for a new code. |
| `web-unavailable` | 409, 503 | Independent updates cannot be enabled without a release source (409). Otherwise the web client is not served here: no bundle is installed, or the installed one speaks a contract this server no longer serves (a web session route), or the server has no place to install one (`PUT /api/server/web`). |
| `who-sees-whom-changed` | 409 | `POST /api/server/who-sees-whom/answer` after who sees whom was changed from `nobody` since the create that asked; the answer is spent. |
| `wrong-password` | 401 | The current password given for a step-up is wrong. |

`PUT /api/ddns` relays the names service's own refusals (`503`, or `429` when rate-limited) with
the codes that service defines.

## Route index

Every route the server registers, exactly as registered. `{path...}` is the rest of the path: a
relpath, or a file's slug on `/view` and `/download`. *token*: any signed-in account; *admin*: an
administrator.

| Route | Auth | Section |
|---|---|---|
| `GET /api/health` | none | [Server administration](#health) |
| `GET /.well-known/hyperdrop-names` | none | [Free names and custom DDNS](#free-names-and-custom-ddns) |
| `POST /api/auth/login` | none | [Signing in](#signing-in) |
| `POST /api/auth/invite` | none | [Signing in](#signing-in) |
| `POST /api/auth/device-link/claim` | none | [Signing in a phone](#signing-in-a-phone-from-a-signed-in-device) |
| `POST /api/auth/device-link/poll` | none | [Signing in a phone](#signing-in-a-phone-from-a-signed-in-device) |
| `DELETE /api/auth/token` | token | [Signing in](#signing-in) |
| `POST /api/web/session` | none | [Web sessions](#web-sessions) |
| `GET /api/web/session` | web session | [Web sessions](#web-sessions) |
| `DELETE /api/web/session` | web session | [Web sessions](#web-sessions) |
| `POST /api/web/session/elevate` | web session | [Web sessions](#web-sessions) |
| `POST /api/web/phone-sign-in` | none | [Signing a browser in with a phone](#signing-a-browser-in-with-a-phone) |
| `POST /api/web/phone-sign-in/poll` | none | [Signing a browser in with a phone](#signing-a-browser-in-with-a-phone) |
| `GET /api/web/login-options` | none | [Signing a browser in with a company login](#signing-a-browser-in-with-a-company-login) |
| `GET /login/{id}/start` | none | [Signing a browser in with a company login](#signing-a-browser-in-with-a-company-login) |
| `GET /login/{id}/callback` | none | [Signing a browser in with a company login](#signing-a-browser-in-with-a-company-login) |
| `POST /login/{id}/acs` | none | [SAML](#saml) |
| `GET /login/{id}/metadata` | none | [SAML](#saml) |
| `GET /scim/v2/ServiceProviderConfig` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/ResourceTypes` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/ResourceTypes/{name}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/Schemas` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/Schemas/{name}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/Users` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `POST /scim/v2/Users` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/Users/{id}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `PUT /scim/v2/Users/{id}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `PATCH /scim/v2/Users/{id}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `DELETE /scim/v2/Users/{id}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/Groups` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `POST /scim/v2/Groups` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/Groups/{id}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `PUT /scim/v2/Groups/{id}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `PATCH /scim/v2/Groups/{id}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `DELETE /scim/v2/Groups/{id}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `GET /scim/v2/{path...}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `POST /scim/v2/{path...}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `PUT /scim/v2/{path...}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `PATCH /scim/v2/{path...}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `DELETE /scim/v2/{path...}` | SCIM token | [SCIM provisioning](#scim-provisioning) |
| `POST /api/web/login/choose` | none | [Signing a browser in with a company login](#signing-a-browser-in-with-a-company-login) |
| `POST /api/web/login/code` | none | [Signing a browser in with a company login](#signing-a-browser-in-with-a-company-login) |
| `GET /api/web/login/device` | none | [Signing an app in with a company login](#signing-an-app-in-with-a-company-login) |
| `POST /api/web/login/device-confirm` | none | [Signing an app in with a company login](#signing-an-app-in-with-a-company-login) |
| `POST /api/me/identities/{provider}/connect` | web session | [Connecting an account to a company login](#connecting-an-account-to-a-company-login) |
| `DELETE /api/me/identities/{provider}` | admin | [Connecting an account to a company login](#connecting-an-account-to-a-company-login) |
| `POST /api/users/{name}/identities` | admin | [Connecting an account to a company login](#connecting-an-account-to-a-company-login) |
| `DELETE /api/users/{name}/identities/{provider}` | admin | [Connecting an account to a company login](#connecting-an-account-to-a-company-login) |
| `GET /api/login-providers` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `GET /api/login-providers/{id}` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `PATCH /api/login-providers/{id}` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `DELETE /api/login-providers/{id}` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers/{id}/credentials` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `DELETE /api/login-providers/{id}/credentials` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers/{id}/directory` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers/{id}/scim-token` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `DELETE /api/login-providers/{id}/scim-token` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `GET /api/login-providers/{id}/scim-people` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers/{id}/scim-people/{scimId}/resolve` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers/{id}/test` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers/{id}/setup-link` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `GET /api/login-providers/{id}/members` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `GET /api/login-providers/{id}/picks` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers/{id}/picks` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/login-providers/{id}/picks/{subject}/message` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `DELETE /api/login-providers/{id}/picks/{subject}` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `GET /api/login-providers/{id}/announcement` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `GET /api/login-providers/{id}/usergroups` | admin | [Setting up a company login](#setting-up-a-company-login) |
| `GET /api/web/login-setup/{token}` | none | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/web/login-setup/{token}` | none | [Setting up a company login](#setting-up-a-company-login) |
| `POST /api/me/web-sign-ins/claim` | token | [Signing a browser in with a phone](#signing-a-browser-in-with-a-phone) |
| `POST /api/me/web-sign-ins/{id}/approve` | token | [Signing a browser in with a phone](#signing-a-browser-in-with-a-phone) |
| `POST /api/me/web-sign-ins/{id}/deny` | token | [Signing a browser in with a phone](#signing-a-browser-in-with-a-phone) |
| `POST /api/auth/desktop-sign-in` | none | [Signing a computer in with a phone](#signing-a-computer-in-with-a-phone) |
| `POST /api/auth/desktop-sign-in/poll` | none | [Signing a computer in with a phone](#signing-a-computer-in-with-a-phone) |
| `POST /api/auth/desktop-sign-in/arrive` | none | [Signing a computer in with a phone](#signing-a-computer-in-with-a-phone) |
| `POST /api/auth/browser-sign-in` | none | [Signing an app in with a company login](#signing-an-app-in-with-a-company-login) |
| `POST /api/auth/browser-sign-in/cancel` | none | [Signing an app in with a company login](#signing-an-app-in-with-a-company-login) |
| `POST /api/auth/browser-sign-in/poll` | none | [Signing an app in with a company login](#signing-an-app-in-with-a-company-login) |
| `POST /api/me/desktop-sign-ins/claim` | token | [Signing a computer in with a phone](#signing-a-computer-in-with-a-phone) |
| `POST /api/me/desktop-sign-ins/{id}/approve` | token | [Signing a computer in with a phone](#signing-a-computer-in-with-a-phone) |
| `POST /api/me/desktop-sign-ins/{id}/deny` | token | [Signing a computer in with a phone](#signing-a-computer-in-with-a-phone) |
| `POST /api/me/desktop-sign-ins/expect` | token | [Signing a computer in with a phone](#signing-a-computer-in-with-a-phone) |
| `GET /api/me/desktop-sign-ins/{id}` | token | [Signing a computer in with a phone](#signing-a-computer-in-with-a-phone) |
| `GET /api/me` | token | [Your account](#your-account) |
| `GET /api/local-addresses` | token | [Your account](#your-account) |
| `GET /api/me/tokens` | token | [Your account](#your-account) |
| `DELETE /api/me/tokens/{id}` | token | [Your account](#your-account) |
| `POST /api/me/device-links` | token | [Signing in a phone](#signing-in-a-phone-from-a-signed-in-device) |
| `GET /api/me/device-links/{id}` | token | [Signing in a phone](#signing-in-a-phone-from-a-signed-in-device) |
| `POST /api/me/device-links/{id}/renew` | token | [Signing in a phone](#signing-in-a-phone-from-a-signed-in-device) |
| `POST /api/me/device-links/{id}/approve` | token | [Signing in a phone](#signing-in-a-phone-from-a-signed-in-device) |
| `POST /api/me/device-links/{id}/deny` | token | [Signing in a phone](#signing-in-a-phone-from-a-signed-in-device) |
| `PATCH /api/me/password` | token | [Your account](#your-account) |
| `GET /api/me/push` | token | [Push notifications](#registering-a-device) |
| `PUT /api/me/push` | token | [Push notifications](#registering-a-device) |
| `DELETE /api/me/push` | token | [Push notifications](#registering-a-device) |
| `PUT /api/me/activity` | token | [Push notifications](#registering-a-device) |
| `GET /api/me/presence` | token | [Push notifications](#registering-a-device) |
| `POST /api/me/positions` | token | [Playing positions](#playing-positions) |
| `GET /api/me/positions/{share}/{slug}` | token | [Playing positions](#playing-positions) |
| `GET /api/me/totp` | token | [Two-factor authentication](#two-factor-authentication) |
| `POST /api/me/totp` | token | [Two-factor authentication](#two-factor-authentication) |
| `POST /api/me/totp/confirm` | token | [Two-factor authentication](#two-factor-authentication) |
| `DELETE /api/me/totp` | token | [Two-factor authentication](#two-factor-authentication) |
| `POST /api/me/totp/recovery` | token | [Two-factor authentication](#two-factor-authentication) |
| `POST /api/me/totp/replace` | token | [Two-factor authentication](#two-factor-authentication) |
| `POST /api/me/totp/replace/confirm` | token | [Two-factor authentication](#two-factor-authentication) |
| `DELETE /api/users/{name}/totp` | admin | [Two-factor authentication](#two-factor-authentication) |
| `POST /api/server/update` | admin | [Updating the server](#updating-the-server) |
| `POST /api/server/update/latest` | admin | [Updating the server](#updating-the-server) |
| `GET /api/server/settings` | admin | [Updating the server](#updating-the-server) |
| `PATCH /api/server/settings` | admin | [Updating the server](#updating-the-server) |
| `POST /api/server/sharing-pause` | admin | [Updating the server](#updating-the-server) |
| `POST /api/server/who-sees-whom/answer` | admin | [Updating the server](#updating-the-server) |
| `PUT /api/server/web` | admin | [The web client](#the-web-client) |
| `POST /api/shares` | token | [Creating a share](#creating-a-share) |
| `GET /api/shares` | token | [Listing shares](#listing-shares) |
| `GET /api/shares/watch` | token | [Watching for changes](#watching-for-changes) |
| `GET /api/shares/changes` | token | [Watching for changes](#watching-for-changes) |
| `GET /api/shares/files` | token | [Watching for changes](#watching-for-changes) |
| `POST /api/shares/delete` | token | [Editing a share](#editing-a-share) |
| `POST /api/shares/edit` | token | [Editing a share](#editing-a-share) |
| `POST /api/shares/{id}/duplicate` | token | [Editing a share](#editing-a-share) |
| `GET /api/shares/{id}` | token | [Reading one share](#reading-one-share) |
| `GET /api/sources` | token | [Linked shares](#browsing-the-servers-folders) |
| `GET /api/sources/browse` | token | [Linked shares](#browsing-the-servers-folders) |
| `GET /api/sources/file` | token | [Linked shares](#browsing-the-servers-folders) |
| `PUT /api/shares/{id}/files/{path...}` | token | [Uploads](#uploads) |
| `DELETE /api/shares/{id}/files/{path...}` | token | [Files and folders](#files-and-folders-in-a-share) |
| `POST /api/shares/{id}/file-links` | token | [Direct links to one file](#direct-links-to-one-file) |
| `DELETE /api/shares/{id}/file-links/{slug}` | token | [Direct links to one file](#direct-links-to-one-file) |
| `POST /api/shares/{id}/move` | token | [Files and folders](#files-and-folders-in-a-share) |
| `POST /api/shares/{id}/folders` | token | [Files and folders](#files-and-folders-in-a-share) |
| `DELETE /api/shares/{id}/folders/{path...}` | token | [Files and folders](#files-and-folders-in-a-share) |
| `POST /api/shares/{id}/batch` | token | [Uploads](#uploads) |
| `PUT /api/shares/{id}/poster` | token | [Previews and gallery records](#previews-and-gallery-records) |
| `POST /api/shares/{id}/thumbs` | token | [Previews and gallery records](#previews-and-gallery-records) |
| `PUT /api/shares/{id}/thumbs/{slug}` | token | [Previews and gallery records](#previews-and-gallery-records) |
| `PUT /api/shares/{id}/gallery` | token | [Previews and gallery records](#previews-and-gallery-records) |
| `POST /api/shares/{id}/preview-ticket` | web session | [Previews and gallery records](#previews-and-gallery-records) |
| `POST /api/shares/{id}/download-ticket` | token | [Previews and gallery records](#previews-and-gallery-records) |
| `POST /api/shares/{id}/open` | web session | [Previews and gallery records](#previews-and-gallery-records) |
| `GET /api/people` | token | [Sharing with people](#sharing-with-people) |
| `GET /api/shares/{id}/people` | token | [Sharing with people](#sharing-with-people) |
| `POST /api/shares/{id}/people` | token | [Sharing with people](#sharing-with-people) |
| `PATCH /api/shares/{id}/people/{kind}/{name}` | token | [Sharing with people](#sharing-with-people) |
| `DELETE /api/shares/{id}/people/{kind}/{name}` | token | [Sharing with people](#sharing-with-people) |
| `GET /api/shares/{id}/history` | token | [Sharing with people](#sharing-with-people) |
| `POST /api/shares/{id}/owner` | token | [Sharing with people](#sharing-with-people) |
| `GET /api/users/{name}/shares` | admin | [Sharing with people](#sharing-with-people) |
| `GET /api/groups` | admin | [Sharing with people](#sharing-with-people) |
| `POST /api/groups` | admin | [Sharing with people](#sharing-with-people) |
| `GET /api/groups/{id}` | admin | [Sharing with people](#sharing-with-people) |
| `PATCH /api/groups/{id}` | admin | [Sharing with people](#sharing-with-people) |
| `DELETE /api/groups/{id}` | admin | [Sharing with people](#sharing-with-people) |
| `PUT /api/groups/{id}/members/{name}` | admin | [Sharing with people](#sharing-with-people) |
| `DELETE /api/groups/{id}/members/{name}` | admin | [Sharing with people](#sharing-with-people) |
| `POST /api/groups/{id}/sync` | admin | [Sharing with people](#sharing-with-people) |
| `GET /api/shared-with-me` | token | [Sharing with people](#sharing-with-people) |
| `GET /api/shared-with-me/changes` | token | [Sharing with people](#sharing-with-people) |
| `GET /api/downloads` | token | [Editing a share](#editing-a-share) |
| `DELETE /api/shares/{id}/poster` | token | [Previews and gallery records](#previews-and-gallery-records) |
| `GET /api/shares/{id}/poster` | token | [Previews and gallery records](#previews-and-gallery-records) |
| `GET /api/shares/{id}/thumbs/{slug}` | token | [Previews and gallery records](#previews-and-gallery-records) |
| `GET /api/shares/{id}/text` | token | [Text shares](#text-shares) |
| `GET /api/shares/{id}/content` | token | [Reading and searching files](#reading-and-searching-files) |
| `GET /api/shares/{id}/content/{path...}` | token | [Reading and searching files](#reading-and-searching-files) |
| `POST /api/shares/{id}/search` | token | [Reading and searching files](#reading-and-searching-files) |
| `GET /api/shares/{id}/uploads/{path...}` | token | [Uploads](#uploads) |
| `POST /api/shares/{id}/publishes` | token | [Atomic publishes](#atomic-publishes) |
| `POST /api/shares/{id}/publishes/{pid}/commit` | token | [Atomic publishes](#atomic-publishes) |
| `DELETE /api/shares/{id}/publishes/{pid}` | token | [Atomic publishes](#atomic-publishes) |
| `PUT /api/shares/{id}/preparing/{path...}` | token | [Uploads](#uploads) |
| `PATCH /api/shares/{id}` | token | [Editing a share](#editing-a-share) |
| `DELETE /api/shares/{id}` | token | [Editing a share](#editing-a-share) |
| `POST /api/live-share` | token | [Live shares](#live-shares) |
| `GET /api/live-share/{id}/jobs` | token | [Live shares](#live-shares) |
| `POST /api/live-share/jobs/{job}` | token | [Live shares](#live-shares) |
| `POST /api/live-share/jobs/{job}/error` | token | [Live shares](#live-shares) |
| `PATCH /api/live-share/{id}` | token | [Live shares](#live-shares) |
| `DELETE /api/live-share/{id}` | token | [Live shares](#live-shares) |
| `GET /api/users` | admin | [Accounts (admin)](#accounts-admin) |
| `POST /api/users` | admin | [Accounts (admin)](#accounts-admin) |
| `GET /api/users/{name}` | admin | [Accounts (admin)](#accounts-admin) |
| `PATCH /api/users/{name}` | admin | [Accounts (admin)](#accounts-admin) |
| `DELETE /api/users/{name}` | admin | [Accounts (admin)](#accounts-admin) |
| `GET /api/usage` | admin | [Usage and logs](#usage-and-logs) |
| `GET /api/admin/log` | admin | [Usage and logs](#usage-and-logs) |
| `GET /api/audit` | admin | [Reading and exporting the audit log](#reading-and-exporting-the-audit-log) |
| `POST /api/audit/export-ticket` | admin | [Reading and exporting the audit log](#reading-and-exporting-the-audit-log) |
| `GET /api/audit/export` | admin or ticket | [Reading and exporting the audit log](#reading-and-exporting-the-audit-log) |
| `POST /api/speedtest` | token | [Upload speed probe](#upload-speed-probe) |
| `GET /api/domain` | admin | [The server's domain](#the-servers-domain) |
| `PUT /api/domain` | admin | [The server's domain](#the-servers-domain) |
| `GET /api/ddns` | admin | [Free names and custom DDNS](#free-names-and-custom-ddns) |
| `GET /api/connectivity` | admin | [Free names and custom DDNS](#free-names-and-custom-ddns) |
| `PUT /api/connectivity` | admin | [Free names and custom DDNS](#free-names-and-custom-ddns) |
| `POST /api/connectivity/check` | admin | [Free names and custom DDNS](#free-names-and-custom-ddns) |
| `GET /api/ddns/available` | admin | [Free names and custom DDNS](#free-names-and-custom-ddns) |
| `PUT /api/ddns` | admin | [Free names and custom DDNS](#free-names-and-custom-ddns) |
| `DELETE /api/ddns` | admin | [Free names and custom DDNS](#free-names-and-custom-ddns) |
| `GET /favicon.ico` | none | [Public routes](#the-routes) |
| `GET /icon.svg` | none | [Public routes](#the-routes) |
| `GET /apple-touch-icon.png` | none | [Public routes](#the-routes) |
| `GET /model-viewer` | none | [Public routes](#the-routes) |
| `GET /card.png` | none | [Public routes](#the-routes) |
| `GET /card-video.png` | none | [Public routes](#the-routes) |
| `GET /card/{id}/poster.jpg` | none | [Public routes](#the-routes) |
| `GET /share/{id}` | none | [Public routes](#the-routes) |
| `GET /share/{id}/status` | none | [Early links](#early-links) |
| `GET /thumb/{id}/{slug}` | none | [Public routes](#the-routes) |
| `GET /view/{id}/{path...}` | none | [Public routes](#the-routes) |
| `GET /site/{id}` | none | [Public routes](#the-routes) |
| `GET /site/{id}/{path...}` | none | [Public routes](#the-routes) |
| `GET /preview/{ticket}/{path...}` | none | [Previews and gallery records](#previews-and-gallery-records) |
| `GET /download/{id}/{path...}` | none | [Public routes](#the-routes) |
| `GET /zip/{id}` | none | [Public routes](#the-routes) |
| `POST /unlock/{id}` | none | [Public routes](#the-routes) |
| `GET /access/{id}` | none | [Public routes](#the-routes) |
| `GET /access/clear` | none | [Public routes](#the-routes) |
| `GET /reaccess/{id}` | none | [Public routes](#the-routes) |
| `GET /f/{fileKey}` | none | [Public routes](#the-routes) |
| `GET /f/{fileKey}/download` | none | [Public routes](#the-routes) |
| `GET /f/{fileKey}/status` | none | [Public routes](#the-routes) |
| `POST /f/{fileKey}/unlock` | none | [Public routes](#the-routes) |
| `GET /receive/{id}` | none | [Receive Inboxes](#the-public-upload-page) |
| `PUT /receive/{id}/files/{name}` | none | [Receive Inboxes](#the-public-upload-page) |
| `GET /{$}` | none | [Public routes](#the-routes) |
| `GET /join` | none | [Public routes](#the-routes) |
| `GET /app` | none | [The web client](#the-web-client) |
| `GET /app/{path...}` | none | [The web client](#the-web-client) |
| `GET /` | none | [Public routes](#the-routes) |
| `POST /api/me/agent-links` | token | [The connect address](#the-connect-address) |
| `POST /mcp` | agent connection | [The protocol](#the-protocol) |
| `POST /mcp/{key}` | agent connection | [The protocol](#the-protocol) |
| `PUT /mcp/uploads` | agent connection | [The protocol](#the-protocol) |
| `PUT /mcp/{key}/uploads` | agent connection | [The protocol](#the-protocol) |
| `GET /mcp` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `GET /mcp/{key}` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `DELETE /mcp` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `DELETE /mcp/{key}` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `GET /.well-known/oauth-protected-resource` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `GET /.well-known/oauth-protected-resource/mcp` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `GET /.well-known/oauth-protected-resource/mcp/{key}` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `GET /.well-known/oauth-authorization-server` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `POST /oauth/register` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `GET /oauth/authorize` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `POST /oauth/approve` | none | [Signing in an AI app](#signing-in-an-ai-app) |
| `POST /oauth/token` | none | [Signing in an AI app](#signing-in-an-ai-app) |
