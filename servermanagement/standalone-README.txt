HyperDrop Server Management @VERSION@ (@BUILD@) for @PLATFORM@

Server Management installs a HyperDrop share server on your own Linux VPS over
SSH (as root or a user with passwordless sudo) and creates its first admin
account. It opens its setup wizard in its own window, on your list of
servers when you have added or installed one before, or on a welcome screen
otherwise, where you can connect an AI agent, set up a VPS or a Synology
NAS, or add a server you already have. Account rescue and Remove sit on
that server's own row in the list once it is there.

What is in this folder:
  hyperdrop-server-management   the wizard; it downloads the newest HyperDrop
                           Server from gethyperdrop.com when it installs
  LICENSE.txt              the licence of Server Management's own code
  THIRD-PARTY-NOTICES.txt  the licences of the third-party code built into it

Server Management is open source, under the GNU Affero General Public
License, version 3 only (AGPL-3.0-only).
Source: https://github.com/hyperdrophq/hyperdrop-server
This release's source is the tag server-management-v@VERSION@-@BUILD@, which
that repository gets once this release's programs have been rebuilt from it
to the same bytes. Its docs/reproducible-builds.md says how to check that
yourself.

What the window needs:
  Windows: the Microsoft Edge WebView2 Runtime, part of Windows 11 and
           installed on Windows 10 by Windows Update.
  Linux:   a desktop session and WebKitGTK for GTK 3 (libwebkit2gtk-4.1 or
           libwebkit2gtk-4.0, which most desktops already have; for example
           "sudo apt install libwebkit2gtk-4.1-0"), on a glibc distribution.
Without it the wizard opens in your default web browser instead; keep the
program running until the wizard says it is done. --browser asks for the
browser on purpose.

How to run it:
  Windows: unzip, then double-click hyperdrop-server-management.exe.
  Linux:   unzip, then in a terminal in this folder:
             chmod +x hyperdrop-server-management
             ./hyperdrop-server-management

On Debian, Ubuntu, Fedora, RHEL or openSUSE, the .deb or .rpm on the download
page is the easier way: it installs WebKitGTK with it, adds Server Management
to your applications menu and puts hyperdrop-server-management on your PATH.
A copy installed that way updates by installing the next package, never by
replacing itself.

From a terminal: hyperdrop-server-management also has its own command line, for
scripts and automation, with install, check, reset-2fa, remove, servers and
update as its commands. For example:
  ./hyperdrop-server-management install --host <ip> --ssh-agent --domain <domain>
Run ./hyperdrop-server-management --help for the full list of commands.

hyperdrop-server-management update checks gethyperdrop.com for a newer signed
release and, when one exists for this computer, downloads it, verifies its
signature and replaces this copy; run it again to use the new version. It
changes nothing while an install, check, reset-2fa, remove or servers add
is running.

For an AI agent: hyperdrop-server-management mcp serves Server Management's own MCP
server on stdin and stdout, for an agent to install, check, reset a second
factor on or remove a server. No tool takes a password, passphrase, TOTP
code or admin-password: each one is asked for, or shown, in a Server Management
window that opens on its own when a job needs it. Connect it by hand, for
example:
  claude mcp add --scope user hyperdrop-server-management -- <path to hyperdrop-server-management> mcp
Run ./hyperdrop-server-management mcp --help for what it serves.

These programs are not code-signed. Windows SmartScreen may warn that the
publisher is unknown: choose "More info", then "Run anyway". The download
page is https://gethyperdrop.com/downloads/server-management/
