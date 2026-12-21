# What Server Management does on your server

Server Management installs a HyperDrop server on a Linux box over SSH, and can later check it,
rescue an account on it, reset a second factor and remove it. To do that it needs root on the
box, or a user with passwordless `sudo`. This page says what it does with that access, in the
order it does it, and names the file that does each step, so you can read the code before you
type the login.

Everything here is in this repository: the program in `servermanagement/`, and the packages it
is built from in `core/`. `servermanagement/publiccore_test.go` lists those packages and fails
when the program links any other, on every system it is built for. How to check that a download
is built from this source is in [`reproducible-builds.md`](reproducible-builds.md#server-management).

Server Management runs on your computer. The window, the command line
(`hyperdrop-server-management install`, `check`, `rescue`, `reset-2fa`, `remove`, `auto-update`,
`servers`, `update`) and
the MCP server for an AI agent (`hyperdrop-server-management mcp`) all run the same code:
`servermanagement/native` does the work, over `core/provision` (SSH and the provisioner),
`core/apibase` (the server's HTTP API), `core/dnssetup` (DNS lookups) and `core/joincode`.

## In short

- What it installs and changes on the box is the list in
  [What the provisioner changes](#what-the-provisioner-changes). No firewall rule, no package
  manager, no `sysctl`, no `sudoers`, no cron job. What can stay in `/tmp` after a run that did
  not finish is named where it happens.
- It installs HyperDrop's official server release, after checking its SHA-256 and its Ed25519
  release signature on your computer. The box checks the SHA-256 again when it has `sha256sum`
  or `shasum`.
- Your SSH password, key passphrase and the new admin password are held in memory for the run.
  None is written to a file on your computer.
- It connects to your box, to gethyperdrop.com (downloads and its own update check), to
  api.gethyperdrop.com (a free `hyperdrop.link` name, and your public address in the Synology
  guide) and to two public DNS resolvers. It sends no usage data anywhere.
- Removing HyperDrop keeps your shares unless you ask for them to be deleted.

## The SSH login

`core/provision/ssh.go` (`SSHDialer.Connect`) makes the connection with Go's
`golang.org/x/crypto/ssh`. It signs in one of three ways: with your SSH agent (`SSH_AUTH_SOCK`),
with a private key file (and its passphrase, when it has one), or with a password. The key file
is read into memory by `servermanagement/native/ssh.go`; the list of servers remembers the key's
path, never its contents.

As `root` it runs commands directly. As any other user, every command that needs root is wrapped
as `sudo -n sh -c '<command>'` (`core/provision/provision.go`, `uninstall.go`, `rescue.go`,
`reset2fa.go`, `autoupdate.go`): `-n` makes `sudo` fail rather than ask, so a user whose `sudo`
wants a password is refused, and no password is ever typed into `sudo`. `check` and an install
run `sudo -n true` first and stop there, before anything is uploaded, with a sentence saying
what to change (`provision.NoSudoError`).

## The host key

`core/provision/hostkey.go` checks the box's SSH host key before any credential is sent. The
first time, it records the key (trust on first use) in a `known_hosts` file in Server
Management's own configuration directory, and in the server's row of the list
(`servermanagement/native/hostkey.go`). After that, a box that presents another key is refused
with `host-key-changed`, before the sign-in. The record is replaced only after you confirm the
new key in Server Management's window (`servermanagement/jobs/run_confirm.go`). An AI agent
cannot supply the key to trust: the window shows the key the box actually presents.

## Check

`check` (`servermanagement/native/ssh.go`, `dialCheck`) runs these commands on the box and
nothing else:

- `uname -sr`;
- `sudo -n true`, for a user other than root;
- when `/usr/local/bin/hyperdrop-server` exists, `hyperdrop-server logs --tail 300`, to show the
  server's own log.

It then asks the server's public `GET /api/health` over HTTPS which install it is.

## Install

`servermanagement/native/install.go` (`Provision`) and `core/provision/provision.go`
(`Provisioner.Provision`).

1. **The address.** The host you type must be the box's public IPv4 address
   (`servermanagement/native/install.go`, with `provision.ClassifyAddress`); the server's
   certificate and DNS records are for that address. Before it signs in over SSH it asks
   `https://<that address>/api/health` once, to learn whether a HyperDrop server already answers
   there.
2. **What is there already.** One command (`ArchProbeCommand`; for a login other than root it
   runs under `sudo -n`, after the `sudo -n true` above, `ArchProbeSudoCommand`) reads the CPU
   architecture (`uname -m`) and, when a HyperDrop server is already installed, its version, its
   admin accounts (`hyperdrop-server admins`) and its domain. A server newer than the one about
   to be installed is not replaced.
3. **The server binary.** `servermanagement/serverdl` reads the release list at
   `https://gethyperdrop.com/downloads/server/releases.json`, downloads the newest release for
   the box's architecture and checks it on your computer before anything is uploaded
   (`core/serverrelease`): the length and SHA-256 the list names, then the Ed25519 release
   signature beside the download, over the uncompressed binary, its version and its
   architecture, under the keys in `core/serversig` (`TrustedKeys`). That binary is the one
   `platforms/linux/build-server.sh` builds from this repository
   ([`reproducible-builds.md`](reproducible-builds.md)).
4. **The upload.** It creates `/tmp/hyperdrop-install` with mode 0700, refusing a directory
   that is a symbolic link or belongs to another user (`PrepareRemoteDirCommand`), and uploads
   three files into it over SFTP, each created new with mode 0600 (`sshSession.UploadProgress`):
   - `hyperdrop-server.gz`, the server;
   - `hyperdrop-provision.sh`, a verbatim copy of [`core/provision/provision.sh`](../core/provision/provision.sh);
   - `hyperdrop-run.sh`, a few lines that set the provisioner's settings and start it
     (`runScript`).
5. **The run.** It starts `hyperdrop-run.sh` detached, so a dropped connection does not stop the
   install, and reads the provisioner's log and exit status from files in that directory until
   it ends. As root the settings are environment assignments in the 0600 run file; as another
   user they are written to a 0600 file that the root shell under `sudo -n sh -c` reads. They
   never appear on a command line, where another user of the box could see them in the process
   list. The run file's first command deletes the run file itself, and the root shell deletes
   the settings file as soon as it has read it, so once the provisioner has started, and however
   the run then ends, no file in that directory holds the password.
6. **Afterwards.** After an install that succeeded, Server Management removes
   `/tmp/hyperdrop-install`. After one that failed, was cancelled, or lost its connection for
   good, the directory stays, with the provisioner's log, the copy of `provision.sh` and
   possibly the uploaded server; the next install reuses it. One case leaves the password
   there: when the connection is lost or you cancel after the upload and before the run starts,
   the uploaded run file (`hyperdrop-run.sh.new`, mode 0600 in the 0700 directory, readable by
   the SSH login and root) still holds it, until the next install replaces it or you delete the
   directory.

The settings are the ones documented at the top of `provision.sh`: the admin's username and
first password, the domain, the public address, whether the server updates itself, whether it
keeps an audit log, and the SHA-256 of the uploaded binary; and, when they apply, your choice
to set a new admin password or to replace the domain on a box that has one, and a certificate
authority address taken from `HYPERDROP_ACME_CA` in your own environment (`envAssigns`).

### What the provisioner changes

`core/provision/provision.sh` runs as root. It is the same script the one-line installer
embeds. It needs systemd and installs no package. On the box it:

- checks the uploaded binary against the SHA-256 it was given, unpacks it, and installs it as
  `/usr/local/bin/hyperdrop-server` (mode 0755), keeping the previous binary as `.old` to roll
  back to;
- creates the system user `hyperdrop`, with no login shell and no home directory of its own;
- creates `/var/lib/hyperdrop` (the data: the database and the shares), owned by
  that user with mode 0700; `/etc/hyperdrop` with `/etc/hyperdrop/server.env` (the settings, mode
  0600; it does not hold the admin password); and `/usr/local/lib/hyperdrop` with `update.sh`,
  the root-owned updater;
- writes three systemd units: `hyperdrop.service` (the server, running as `hyperdrop` with only
  the capability to bind ports 80 and 443, a read-only system, no access to `/home`, and a
  memory limit), and `hyperdrop-update.path` with `hyperdrop-update.service`, which run
  `update.sh` when the server has staged an update. `update.sh` installs a staged binary only
  when the binary already installed verifies its release signature
  ([`security.md`](security.md#updates)); after such an update it rewrites the three units and
  itself from the new binary, keeps the binary it replaced as `hyperdrop-server.old`, and
  records a refused update in `/usr/local/lib/hyperdrop/refused`;
- on a box with no swap at all, and with room for it, creates a 512 MiB `/swapfile` and adds
  one line for it to `/etc/fstab`, under a comment naming HyperDrop;
- writes the first admin password to a file only the `hyperdrop` user can read, which the
  server reads and deletes when it first starts;
- enables and starts the units, then waits for the server's `/api/health` to answer on the
  box's own loopback address. When it does not, an update puts the previous binary and unit
  back; a first install that never answers is left as it is (the binary, the units, the user,
  the data directory, and the password file until the server reads it), for you to look at or
  to take away with `remove`.

It does not open or change a firewall, call `apt`, `dnf` or any package manager, or change
`sysctl`, `sudoers` or cron, and it leaves no file outside the paths above. To learn what the
box allows, it also creates and at once deletes an empty test file in `/etc/systemd/system`,
`/usr/local/bin`, `/usr/local/lib/hyperdrop` and the data directory, runs one short-lived
systemd unit that tests the updater's sandbox, and on a system with SELinux gives the binary
its label (`restorecon`).

On a box whose data already has an administrator it installs nothing unless you choose to set a
new admin password: in the window, at the terminal's question, or with `--reset-admin`. It then
replaces the binary, the units and `server.env`, keeps the shares and the accounts, and sets
that password on the administrator (a username the box does not have yet becomes a new
administrator beside the others). When you give another domain than the one the box serves,
you are asked whether to keep the old one; if you do not, it deletes the stored domain and free
name, so the server takes the new one.

### The first admin and the join code

The first admin's password is 22 random characters from `crypto/rand`
(`core/randpass`, `Admin`). It is made on your computer and kept in memory. It reaches the box
inside the 0600 run file described above, which deletes itself before the provisioner starts.

When the server is up, Server Management signs in to it once with that password
(`POST /api/auth/login`, `servermanagement/native/session.go`) to finish the setup, then signs
that session out. It shows you the password and a join code in its window
(`servermanagement/jobs/run_install.go`, `handBack`); the command line prints them only to a
terminal, or when you pass `--reveal`.

**The join code contains the password.** It is the text `hdjoin1.` followed by the server's
address, the username and the password, base64-encoded and not encrypted
(`core/joincode`). It is how the HyperDrop app signs in without retyping; treat it as you would
the password. Server Management writes neither to a file on your computer, and neither is ever
given to an AI agent: the MCP server's answers are scrubbed of every secret a job holds
(`servermanagement/jobs/job.go`, `NoteSecret`). **Open in HyperDrop** hands the join link to
your system's opener (`core/agents`, `OpenerCommand`): on macOS on the opener's standard input;
on Linux as an argument of `xdg-open`, which another user of your computer could read in the
process list for the moment it runs; on Windows as an argument of `rundll32`, which an
administrator of the computer could read the same way.

### The domain

Server Management never changes DNS. For a domain of your own it shows the two `A` records to
create (`core/dnssetup`, `Records`: the domain and `files.<domain>`) and then waits for them,
asking the public resolvers `1.1.1.1` and `8.8.8.8` (`core/dnssetup/waiter.go`,
`core/apibase/dnsfallback.go`).

For a free `<name>.hyperdrop.link` name it asks HyperDrop's name registry,
`api.gethyperdrop.com`, whether the name is free (`GET /v1/available`). The claim itself is made
by your server, through its own API (`PUT /api/ddns`), not by Server Management. The Synology
guide, in the window or through an agent, also asks the registry which public address your
request comes from (`GET /v1/ip`), whichever kind of name you use, to fill in your network's
public address for you.

## Remove

`core/provision/uninstall.go`. From the window, or started by an AI agent, it waits for you to
confirm in the window by typing the host (`servermanagement/jobs/run_remove.go`); on the command
line, `remove` runs only with `--confirm` and the host typed again
(`servermanagement/cli/remove.go`). It uploads `provision.sh` again, as
`/tmp/hyperdrop-uninstall.sh` (it holds no secret, and is deleted when the removal ends; a
cancelled removal can leave it), and runs it with `HYPERDROP_UNINSTALL=1`. That stops and
disables the units and deletes them, deletes `/usr/local/bin/hyperdrop-server`, the updater
under `/usr/local/lib/hyperdrop` and `/etc/hyperdrop`, and removes the swap file only when
`/etc/fstab` carries HyperDrop's own line for it.

**Your data stays**: `/var/lib/hyperdrop` and the `hyperdrop` user are kept, so a later install
finds every share and account. Only when you choose to delete the data (`--purge`) does it also
remove `/var/lib/hyperdrop` and the user. It does not touch DNS.

## Account rescue and the second factor

For when no administrator can sign in. Both stop and start the service as root and run the
server's own commands as the `hyperdrop` user (as root on a box that has neither `setpriv` nor
`runuser`). From the window, or started by an AI agent, both wait for your confirmation in the
window; a rescue lists the box's accounts first, so that the window can show them. On the
command line the command you type is the confirmation: `reset-2fa --account <name>` and
`rescue --account <name> --set-password` (the new password is typed at a prompt, never passed
as an argument) run as given.

- **Reset a second factor** (`core/provision/reset2fa.go`): stops the service, runs
  `hyperdrop-server reset2fa <account>`, starts the service.
- **Rescue an account** (`core/provision/rescue.go`): lists the accounts
  (`hyperdrop-server accounts`); you pick one and type its new password in the window. The
  password is uploaded over SFTP into a directory made with `mktemp -d` under `umask 077`, the
  service is stopped, the password is copied to a 0600 file of the `hyperdrop` user and the
  upload deleted, `hyperdrop-server setpassword <account>` reads that file (on a server too old
  to have it, `resetadmin`; and `reset2fa` runs too, when you asked for it), the file is deleted
  and the service is started. If the connection is lost after the upload and before that
  starts, the uploaded file stays until a later rescue on that box removes it.

Both first read the data directory's `secret` file over SSH, derive the server's identity from
it in memory on your computer, and refuse when your list holds another identity for that host.
A host your list holds no identity for is not checked.

Server Management can also switch a server's automatic updates on or off: over SSH
(`core/provision/autoupdate.go`: `hyperdrop-server auto-update on|off`, then a signal that makes
the running server read the switch), or, from the window, through the server's own API, signed
in as an administrator with the password and code you type
(`servermanagement/native/autoupdate.go`).

## What it connects to

| Where | Why | Code |
|---|---|---|
| Your box, port 22 (or the port you give) | Everything above | `core/provision/ssh.go` |
| Your server, HTTPS | Its public `/api/health`; and signing in as the administrator, with the password it just made or one you type, for the steps that need it (finishing an install, claiming a free name, adding a server installed another way, switching automatic updates) | `core/apibase`, `servermanagement/native/session.go` |
| `gethyperdrop.com` | The server release list and binary; the list of Server Management releases, to tell you when a newer one is out | `servermanagement/serverdl`, `servermanagement/update` |
| `api.gethyperdrop.com` | Whether a free name is available; in the Synology guide, your public address | `core/apibase/ddns.go` |
| `1.1.1.1` and `8.8.8.8`, port 53 | Looking up your own domain while its records settle, and when your system's resolver does not know it yet | `core/apibase/dnsfallback.go` |

There is no analytics, crash reporting or other usage data in the program.

Three environment variables point these at another address, for testing:
`HYPERDROP_SERVER_DOWNLOADS`, `HYPERDROP_NAMES_URL` (`servermanagement/native/native.go`) and
`HYPERDROP_SERVER_MANAGEMENT_MANIFEST` (`servermanagement/update/manifest.go`). A download from
there must still verify under the same signature keys.

An update of Server Management itself is installed only when you ask for it, and only when the
download's Ed25519 signature verifies under the keys in `core/serversig` (`ManagementKeys`)
(`servermanagement/update`). A copy installed from a `.deb` or an `.rpm` never replaces itself;
your package manager updates it.

## What it keeps on your computer

In its configuration directory (`servermanagement/configdir.go`):
`~/Library/Application Support/HyperDrop Server Management` on macOS,
`%APPDATA%\HyperDrop Server Management` on Windows, `~/.config/hyperdrop-server-management` on
Linux (under `$XDG_CONFIG_HOME` when that is set).

- `servers.json`: your list of servers. Each row holds the host, port and user, which kind of
  login it used and the path of the key file, the host key, the domain, the admin's username,
  and the server's identity and version. No password, passphrase or token
  (`servermanagement/servers`).
- `known_hosts`: the SSH host keys it has recorded.
- `jobs/`: one small file per running job, deleted when the job ends, holding the address and
  one-time token of that job's window (`servermanagement/jobs/record.go`).
- `update-check.json` and `mcp-clients.json`: when it last looked for an update, and which AI
  agents you connected.
- `busy.lock`, `busy/` and the lock files in `jobs/`: which job is running, so two do not act
  on one box at once (`servermanagement/jobs/busy.go`, `lock.go`).

Outside that directory:

- **Connect my agent** adds Server Management to that agent's own MCP configuration, through
  the agent's command line or its configuration file (`core/agents`), when you ask for it.
- On Windows it registers the `hyperdrop-server-management://` link for your user, in the
  per-user registry (`servermanagement/scheme`), so the HyperDrop app can open it.
- The system web view that draws the window (WebView2, WebKitGTK, WKWebView) keeps its own
  profile and cache where that system puts them; on Windows that is
  `%LOCALAPPDATA%\HyperDrop Server Management\WebView2` (`servermanagement/window`).

The window is a page served by Server Management itself on `127.0.0.1`, on a port of its own
(`servermanagement/serve`). The empty page and its script are served to any local request that
names the right origin; every screen and every action needs the session that only the one-time
token it was opened with can start. It refuses requests from any other origin, and on macOS
and Linux closes a connection from another user of the computer unread, where the system lets
it tell whose the connection is (`core/loopbackpeer`); on Windows the token and the origin
check are the protection.

## With an AI agent

`hyperdrop-server-management mcp` lets an agent start the jobs above
(`servermanagement/mcpserver/tools.go`). No tool has a parameter or an answer for a password, a
passphrase, a one-time code or the admin password: a job that needs one opens a Server
Management window and asks you there. Installing a server, removing one, rescuing an account,
resetting a second factor, setting a new admin password on a box that has an administrator and
trusting a changed host key are confirmed by you in that window; an agent can start them and
cannot answer them. An install an agent starts waits on a screen that names the box, the login
and the address it would serve, and touches nothing on the box until you choose Install
HyperDrop (`servermanagement/jobs/run_install.go`, `WaitConfirmInstall`); an install you type at
the command line asks nothing more.

A check is not in that list: it changes nothing on the box. One that signs in with your SSH
agent or a key file without a passphrase runs without asking you, and on a box it has not met it
records the host key. `check_server` gives the agent the last 300 lines of the server's log, and
`ssh_keys` the paths of the key files in your `~/.ssh` (it reads the start of each file there to
tell which are private keys, and gives the agent no file's contents).

## Build it yourself

```sh
cd servermanagement
go vet ./... && go test ./...
./build-program.sh out               # the seven Windows and Linux programs, as released
./build-mac.sh                       # on a Mac: the app, for this Mac, ad hoc signed
```

The Windows and Linux programs are pure Go (`CGO_ENABLED=0`). They open their window through
the system's own web view when it is there (WebView2 on Windows, WebKitGTK on Linux) and in your
browser otherwise.

The Mac app can be built from this source but not compared byte for byte with the download: it
links C code for its window and carries Apple's signature and notarization.

The third-party code linked into the program is listed, with each licence, in
[`servermanagement/THIRD-PARTY-NOTICES.txt`](../servermanagement/THIRD-PARTY-NOTICES.txt).
