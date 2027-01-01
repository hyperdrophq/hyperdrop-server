# HyperDrop Server in Docker

The image is `ghcr.io/hyperdrophq/hyperdrop-server`, for x86_64 and ARM64. It holds the same server
file the Linux installer downloads, on Alpine Linux. The [Linux installer and the Synology
package](../README.md#install) can update the server themselves; a container is
[updated by you](#update).

## Before you start

- A public IPv4 address, on the server or on your router.
- Two DNS `A` records pointing at it: your domain, such as `share.example.com`, and
  `files.share.example.com`. Uploaded files are served from the second one, which keeps them apart
  from your sign-in.
- Ports 80 and 443 free on the machine. If a reverse proxy already uses them, read
  [Behind a reverse proxy](#behind-a-reverse-proxy).

## Start it

1. Download [`compose.yaml`](../compose.yaml) into an empty folder:

   ```sh
   curl -fsSLO https://raw.githubusercontent.com/hyperdrophq/hyperdrop-server/main/compose.yaml
   ```

2. In it, set `HYPERDROP_DOMAIN` to your domain and `HYPERDROP_IP` to the server's public IPv4.
   Behind a home or office router, remove `HYPERDROP_IP`, set `HYPERDROP_BEHIND_NAT: "1"`, and
   forward ports 80 and 443 to this machine.

3. Write the first administrator's password beside it, with `printf` and not `echo`, whose line
   break would become part of the password:

   ```sh
   printf '%s' 'a long password' > admin_password.txt
   ```

   The server runs as user 10001 and must be able to read this file. If its log says `permission
   denied`, run `chmod 644 admin_password.txt`, and keep the folder itself closed to other users.

4. Start it:

   ```sh
   docker compose up -d
   docker compose logs -f
   ```

The certificate arrives within a minute or so. Then sign in as `admin` in an
[app](https://gethyperdrop.com/downloads/) or at `https://share.example.com/app`. The password is
read only when the data is empty, so you can empty `admin_password.txt` afterwards. Keep the file:
Compose needs it to start.

To use a free `<name>.hyperdrop.link` address, set `HYPERDROP_DDNS_NAME: <name>` in place of
`HYPERDROP_DOMAIN`. The name works only after you approve it in your
[HyperDrop account](https://gethyperdrop.com/docs/address/#free-name). Until then the server answers
at its IP address, and `/app` does not open in a browser. Start the server, connect to
`https://203.0.113.10` (your server's IPv4) as `admin` in the desktop app, and choose **Open
Account** on the server's **Domain** row. With the
[command line](https://gethyperdrop.com/downloads/cli/), the second command prints the approval link:

```sh
hyperdrop connect https://203.0.113.10 --user admin
hyperdrop ddns status
```

Every other setting is in [configuration.md](configuration.md#environment-variables).

## Share folders of this machine

Mount each folder and name it in `HYPERDROP_LINKED_ROOTS`, with a colon between two:

```yaml
    environment:
      HYPERDROP_LINKED_ROOTS: /shared/photos:/shared/films
    volumes:
      - data:/data
      - /volume1/photos:/shared/photos:ro
      - /volume1/films:/shared/films:ro
```

User 10001 must be able to read the files. If a folder cannot be opened, allow that user on it, for
example with `setfacl -R -m u:10001:rX /volume1/photos`, or make the folder readable by everyone.
`:ro` lets the server read a folder and never change it.

## Update

The container does not replace its own server. Its administrators are told when a release is out.
Then run:

```sh
docker compose pull
docker compose up -d
```

`:1` follows every release of version 1. Write a full version, such as `:1.20.0`, to choose each
update yourself. **Update Server** in the apps does not work on a container, and says so.

## Back up

Everything is in the `data` volume: the database, the files, the certificates and the server's
identity. Stop the server, copy the whole volume, and start it again:

```sh
docker compose stop
docker compose run --rm --no-deps -T --entrypoint tar hyperdrop -C /data -cf - . > hyperdrop-data.tar
docker compose start
```

**`docker compose down -v` deletes that volume, with every shared file.** `docker compose down`
keeps it.

## The visitor's address

The server slows down password guessing by address: after several wrong passwords it refuses that
address for a while. This works only when the container sees each visitor's own address. With some
setups it sees one address for everybody, and one person guessing passwords then locks everyone out:

- rootless Docker, depending on its network driver;
- visitors over IPv6 when the container has only IPv4;
- a reverse proxy that is not set up as below.

On a Linux machine, `network_mode: host` in place of `ports:` lets the server see addresses itself.
The server does not run as root, so the machine must then let every user open ports from 80 up:
`sudo sysctl net.ipv4.ip_unprivileged_port_start=80`, and the same line in a file under
`/etc/sysctl.d/` to keep it after a restart.

## Behind a reverse proxy

The server keeps its own certificates, so the proxy must pass the connection on **without opening
it** (TCP or SNI passthrough), for both the domain and its `files.` name. An ordinary HTTP proxy
rule does not work. Send the PROXY protocol header with it, and name the proxy's address:

```yaml
    environment:
      HYPERDROP_TRUSTED_PROXIES: 172.20.0.5
```

The [reverse proxy guide](https://gethyperdrop.com/docs/reverse-proxy/) has the proxy's side.

## A lost administrator password

```sh
printf '%s' 'a new long password' | docker compose exec -T hyperdrop sh -c \
  'umask 077; cat >/tmp/p; HYPERDROP_ADMIN_PASSWORD_FILE=/tmp/p hyperdrop-server resetadmin'
```

It signs out every device of that account. The shares stay.

## Check the image

The server in the image is byte for byte the release's, which anyone can
[rebuild from this source](reproducible-builds.md). Compare its sum with the one in the message of
the release's tag:

```sh
docker run --rm --entrypoint sha256sum ghcr.io/hyperdrophq/hyperdrop-server:1 /usr/local/bin/hyperdrop-server
```

[`docker.yml`](../.github/workflows/docker.yml) builds and publishes the image on GitHub, and stops
when the file it built is not the one the release signed.
