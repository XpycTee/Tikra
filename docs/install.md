---
title: Install Tikra with Docker or RouterOS Container
description: Install Tikra with Docker, Docker Compose, or as a MikroTik RouterOS container. Set environment variables and connect it to your RouterOS CA step by step.
---

# Installation

## Docker

Replace the example domains, RouterOS URL, credentials, and CA name before
starting the container. The HTTP examples are for trusted networks; prefer HTTPS
for RouterOS REST and protect credentials in your deployment configuration.

### With docker run

```bash
docker run -d --name tikra \
  -e TIKRA_BASE_URL=http://acme.example.com:8000 \
  -e TIKRA_ALLOWED_DOMAINS=server.example.com \
  -e TIKRA_MIKROTIK_URL=http://router.example.com \
  -e TIKRA_MIKROTIK_USER=acme-bot \
  -e TIKRA_MIKROTIK_PASSWORD=SUPER_SECRET \
  -e TIKRA_MIKROTIK_SIGNING_CA_NAME=Tikra-CA \
  -p 8000:8000 \
  -v ./data:/data \
  ghcr.io/xpyctee/tikra:latest
```

### Docker Compose

```yaml
services:
  tikra:
    image: ghcr.io/xpyctee/tikra:latest
    container_name: tikra
    environment:
      - TIKRA_BASE_URL=http://acme.example.com:8000
      - TIKRA_ALLOWED_DOMAINS=server.example.com
      - TIKRA_MIKROTIK_URL=http://router.example.com
      - TIKRA_MIKROTIK_USER=acme-bot
      - TIKRA_MIKROTIK_PASSWORD=SUPER_SECRET
      - TIKRA_MIKROTIK_SIGNING_CA_NAME=Tikra-CA
    ports:
      - "8000:8000"
    volumes:
      - tikra-data:/data
    restart: unless-stopped

volumes:
  tikra-data:
```

The repository's `docker-compose.yml` reads application settings from `.env`.
Create the file from the example and configure the public base URL and RouterOS
CA credentials. For local testing, you can enable debug mode instead:

```bash
cp example.env .env
```

Build and start Tikra:

```bash
docker compose up -d
docker compose logs -f tikra
```

The container listens on `0.0.0.0:8000` and `[::]:8000` by default. These are
separate IPv4 and IPv6-only sockets, so the container accepts both families
without depending on the system's dual-stack setting. Set `TIKRA_LISTEN_HOST` and
`TIKRA_LISTEN_PORT` in `.env` to change the listener. Compose also publishes
the configured HTTP port and the HTTPS port (`TIKRA_HTTPS_PORT`, default
`8443`) on the host. With direct HTTPS in `auto` mode, Tikra stores the
interface certificate and key it generates in the persistent `tikra-data`
volume under `/data/https/`. Compose sets `TIKRA_DATA_DIR=/data` and stores the
SQLite database in that volume.

Stopping the service with `docker compose down` keeps the
database. Remove the volume only when you intend to delete that data. The image
runs as a non-root user and does not include `.env` or other local data.

The container entrypoint validates the same application settings that Tikra
uses. It then checks that it can create and write to the data directory before
starting Uvicorn. Invalid configuration or an unwritable data directory stops
startup with an error.

## MikroTik container

Tikra can run as a RouterOS container on RouterOS 7.23 or later. The example
below mirrors the Docker configuration. It uses the `ghcr.io` image, stores
Tikra data on `disk1`, listens on port `8000`, and reaches the RouterOS REST API
over the local network. It is tested on CHR arm64 with RouterOS 7.24.8.

Prerequisites:

- the `container` package is installed and container mode is enabled in
  device-mode. RouterOS requires physical confirmation.
- an external disk is attached as `disk1`. Do not use the built-in storage.
- the RouterOS signing CA `Tikra-CA` exists, and the RouterOS REST user
  and group are prepared as described in
  [Preparing RouterOS](routeros.md#preparing-routeros).
- the DNS name in `TIKRA_BASE_URL` resolves to the Tikra container.

### Network and DNS

Create a veth, bridge, and NAT for the container network:

```routeros
/interface/veth/add name=veth-tikra address=172.20.0.2/24 gateway=172.20.0.1
/interface/bridge/add name=docker-br
/ip/address/add address=172.20.0.1/24 interface=docker-br
/interface/bridge/port/add bridge=docker-br interface=veth-tikra
/ip/firewall/nat/add chain=srcnat action=masquerade src-address=172.20.0.0/24
```

Point the ACME hostname directly at the container address. RouterOS's built-in
ACME client requires a hostname in `directory-url`. It does not accept an IP
literal:

```routeros
/ip/dns/static/add name=acme.example.com address=172.20.0.2
```

Allow LAN access to the container and container access to the router as your
firewall requires. If you want RouterOS to treat `docker-br` as a LAN interface:

```routeros
/interface/list/member/add list=LAN interface=docker-br
```

If `acme.example.com` must resolve to the router address instead, add a
destination NAT rule for port `8000`. Make sure RouterOS clients can reach the
container directly or through NAT:

```routeros
/ip/firewall/nat/add chain=dstnat action=dst-nat dst-address=192.168.88.1 \
    dst-port=8000 protocol=tcp to-addresses=172.20.0.2 to-ports=8000
```

### RouterOS REST user

Create the CA provider user restricted to the container address. Tikra's
RouterOS CA group needs the policies described in
[Preparing RouterOS](routeros.md#preparing-routeros):

```routeros
/user/group/add name=tikra policy=rest-api,api,read,write,sensitive,ftp,policy,test
/user/add name=acme-bot group=tikra address=172.20.0.2 password="SUPER_SECRET"
```

Make sure the RouterOS web service is enabled and reachable from
`172.20.0.2`. Plain HTTP (`TIKRA_MIKROTIK_URL=http://router.example.com`) works, but
it sends REST credentials unencrypted. For HTTPS, enable `www-ssl` with a valid
certificate, set `TIKRA_MIKROTIK_URL=https://...`, and mount the issuing CA
certificate into the container.

### Environment and persistent data

Create the environment list and the persistent `/data` mount:

```routeros
/container/envs/add list=tikra-env key=TIKRA_BASE_URL value="http://acme.example.com:8000"
/container/envs/add list=tikra-env key=TIKRA_DATA_DIR value="/data"
/container/envs/add list=tikra-env key=TIKRA_ALLOWED_DOMAINS value="server.example.com"
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_URL value="http://router.example.com"
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_USER value="acme-bot"
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_PASSWORD value="SUPER_SECRET"
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_SIGNING_CA_NAME value="Tikra-CA"
/container/mounts/add list=tikra-data src=disk1/tikra/data dst=/data
```

Adjust the values to match your deployment. Quote values that contain `*`,
`!`, or other shell-like characters. `TIKRA_DATA_DIR=/data` is also the image
default, but setting it explicitly documents the mount.

### Pull and start the container

Set the extraction directory on the external disk and add the container:

```routeros
/container/config/set tmpdir=disk1/tmp
/container/add name=tikra \
    remote-image=ghcr.io/xpyctee/tikra:latest \
    interface=veth-tikra \
    root-dir=disk1/images/tikra \
    envlists=tikra-env \
    mountlists=tikra-data \
    logging=yes \
    start-on-boot=yes \
    restart-policy=always
```

If your RouterOS version does not accept the full registry name in
`remote-image`, set `registry-url=https://ghcr.io` in `/container/config` and
use `remote-image=xpyctee/tikra:latest`.

Wait for the image download and extraction to finish (`status=stopped`), then
start the container:

```routeros
/container/print
/container/start tikra
/container/print detail where name=tikra
/log/print follow where topics~"container"
```

The first start takes about 30-45 seconds. The container shows the `R` and `H`
flags when its healthcheck passes.

Leave `TIKRA_LISTEN_HOST` at its default `0.0.0.0,::`. The image healthcheck
probes `http://localhost:8000/livez`. If you bind only `0.0.0.0`, RouterOS may
mark the container unhealthy because `localhost` resolves to `::1`. In that
case, override the check:

```routeros
/container/set tikra healthcheck-cmd="wget -q --tries=1 --spider http://127.0.0.1:8000/livez" \
    healthcheck-interval=00:00:30 healthcheck-start-period=00:01:00
```

### Verify the setup

Check liveness, RouterOS readiness, and the ACME directory:

```routeros
/tool/fetch url="http://172.20.0.2:8000/livez" output=user as-value
/tool/fetch url="http://172.20.0.2:8000/readyz" output=user as-value
/tool/fetch url="http://acme.example.com:8000/directory" output=user as-value
```

`/readyz` must return `{"status":"pass","checks":{"mikrotik":{"status":"pass"}}}`.
You can then configure the RouterOS ACME client:

```routeros
/certificate/add-acme name=tikra-test \
    directory-url="http://acme.example.com:8000/directory" \
    domain-names=server.example.com
```

### Data and updates

Tikra stores its SQLite database in `disk1/tikra/data/tikra.db` through the
`/data` mount. Stop the container before copying the files for a consistent
backup. To update the image:

```routeros
/container/stop tikra
/container/update tikra
/container/start tikra
```

Removing the container with `/container/remove tikra` keeps the mounted data
directory on `disk1`. Remove that directory only when you intend to delete the
database.

For HTTPS to RouterOS REST with a private CA, copy the CA file to RouterOS
storage, add a read-only mount, and set `TIKRA_MIKROTIK_TLS_CA_FILE`:

```routeros
/container/mounts/add list=tikra-certs src=disk1/tikra/certs dst=/certs mode=ro
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_TLS_CA_FILE value="/certs/https-ca.crt"
```

Then include `tikra-certs` in `mountlists` (`mountlists=tikra-data,tikra-certs`)
and change `TIKRA_MIKROTIK_URL` to `https://...`. Do not use
`TIKRA_MIKROTIK_TLS_VERIFY=false` outside a trusted test network.


## Backup, restore, and upgrades

Before upgrading, read the release notes and test the new version and restore
procedure in an isolated environment. Stop all Tikra instances and other SQLite
writers, then copy the entire data directory, including any `tikra.db-wal` and
`tikra.db-shm` files if present. Do not copy a live SQLite database file on its
own: WAL transactions may not yet be in the main file. Back up configuration and
EAB profiles separately, and protect all backups and HTTPS private keys from
unauthorized access. The RouterOS CA and its private key need their own secure
RouterOS backup and recovery procedure.

To restore, stop all Tikra instances, restore the consistent data directory and
matching configuration from the same backup, check permissions, and start one
instance. Verify `/readyz`, the directory, and a test issuance before resuming
normal use. A database restore does not roll back RouterOS CA state; reconcile
any issuance or revocation performed since the backup before relying on it.
Keep the backup until recovery is verified.
