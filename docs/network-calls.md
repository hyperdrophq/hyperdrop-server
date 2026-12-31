# Network calls the server makes on its own

Everything the server connects to without a visitor or an app asking, and how to turn it off where
it can be. The server sends no analytics, crash reports or usage data.

## Certificates

ACME (Let's Encrypt by default) for the domain and its `files.` origin, and a
separate certificate for its public IPv4.

## Release check

2 to 32 minutes after boot and then about once a day it reads the official release
manifest from `gethyperdrop.com` and tells the server's admins when a newer release is out. An
official build (one HyperDrop's release scripts link with `-X main.official=true`) on a Linux
install with the root updater unit, when automatic updates are on, also installs that release once its Ed25519 signature verifies against the keys in
`server/internal/updatesig`. A build of your own only reports the release and never replaces
itself; an admin can still install the official release over it with Update Server in the
HyperDrop apps. Turn the check off with `HYPERDROP_SERVER_RELEASES=` (empty).
A new server starts with automatic updates on unless it is installed with
`HYPERDROP_AUTO_UPDATE=0` ([`docs/configuration.md`](configuration.md#environment-variables));
a server keeps the switch its volume stored, whatever a later install says.

## Web app updates

The web app is part of the server and works without a download. Only when an administrator turns on
separate web updates, the server also reads the web release list from `gethyperdrop.com` every 15 to
20 minutes. Prevent it with `HYPERDROP_WEB_RELEASES=` (empty).

## Push relay

When an account signs in a phone, the server sends end-to-end encrypted
notifications through HyperDrop's relay (the relay sees only ciphertext). Turn it off with
`HYPERDROP_PUSH_RELAY=` (empty).

## Free names

Only when the owner asks for a free `<name>.hyperdrop.link` address, the server
talks to HyperDrop's name registry to claim it and keep its address current.

## Custom DDNS

Only when an admin sets up a DDNS recipe, the server sends that recipe's
requests to the provider it names.

## Address checks

While a free name or a DDNS recipe is configured, the server learns its
public IPv4 from HyperDrop's name registry (`GET /v1/ip`) about every five minutes and checks
its own records by asking the public resolvers `1.1.1.1` and `8.8.8.8` (then the system
resolver) and by fetching its own `/api/health` over HTTPS at its public address. A server with
its own domain and neither makes these checks only when an admin runs one
(`POST /api/connectivity/check`); its schedule sends nothing besides the reachability check
below (behind NAT only).

## Reachability check

A server installed behind NAT (`HYPERDROP_BEHIND_NAT=1`) asks the
same registry which public address it leaves from and whether its ports 443 and 80 answer from
outside, at boot, on a domain change and every 30 minutes, so the apps can say what the router
still needs. It also asks the router itself over
UPnP for its external address (it never opens a port).

## Single sign-on

Only when an administrator sets up a company login, the server talks to that identity provider: while
the setup is saved or tested, when someone signs in, and on a schedule to follow the provider's
directory or its published sign-in details.
