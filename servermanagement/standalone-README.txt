HyperDrop Server Management @VERSION@ (@BUILD@) for @PLATFORM@

Server Management installs a HyperDrop share server on your own Linux VPS over
SSH (as root or a user with passwordless sudo) and creates its first admin
account. It opens its setup wizard in your default web browser; keep this
window open until the wizard says it is done. The wizard opens on your list
of servers when you have added or installed one before, or on a welcome
screen otherwise, where you can connect an AI agent, set up a VPS or a
Synology NAS, or add a server you already have. Reset two-factor and Remove
sit on that server's own row in the list once it is there.

What is in this folder:
  hyperdrop-server-management   the wizard; it downloads the newest HyperDrop
                           Server from gethyperdrop.com when it installs

How to run it:
  Windows: unzip, then double-click hyperdrop-server-management.exe.
  Linux:   unzip, then in a terminal in this folder:
             chmod +x hyperdrop-server-management
             ./hyperdrop-server-management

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
