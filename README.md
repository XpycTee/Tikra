# Tikra — Self-Hosted ACME Server for MikroTik RouterOS

[![Tests](https://img.shields.io/github/actions/workflow/status/XpycTee/Tikra/tests.yml?branch=main&style=for-the-badge&label=tests)](https://github.com/XpycTee/Tikra/actions/workflows/tests.yml)
[![Container](https://img.shields.io/badge/ghcr.io-xpyctee%2Ftikra-blue?style=for-the-badge)](https://github.com/XpycTee/Tikra/pkgs/container/tikra)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)
[![Status: beta](https://img.shields.io/badge/status-beta-orange?style=for-the-badge)](https://github.com/XpycTee/Tikra/releases)

**Website & docs:** https://xpyctee.github.io/Tikra/ · **Releases:** https://github.com/XpycTee/Tikra/releases

Tikra is a lightweight, self-hosted ACME v2 Registration Authority (RA) built with
FastAPI. It lets standard ACME clients such as certbot, acme.sh, lego, and
RouterOS's built-in `/certificate/add-acme` obtain certificates signed through
your own MikroTik RouterOS certificate authority. It implements the core ACME v2
flow for account registration, orders, authorizations, challenge validation, CSR
finalization, certificate download, and account key rollover.

## What you get

- A self-hosted ACME v2 server with `http-01` and `dns-01` validation
- Certificates signed by your existing MikroTik RouterOS CA
- Docker, Docker Compose, and native RouterOS container deployments
- External Account Binding, domain allowlisting, direct HTTPS, and structured logging

## Quick start

The fastest path is Docker Compose with an `.env` file:

```bash
cp example.env .env
docker compose up -d
```

Edit `.env` first to set `TIKRA_BASE_URL`, the `TIKRA_MIKROTIK_*` RouterOS CA
settings, and `TIKRA_ALLOWED_DOMAINS`. See [Docker](#docker) for a standalone
`docker run` example and [MikroTik container](#mikrotik-container) for running
Tikra on RouterOS itself.

> [!WARNING]
> Tikra signs certificates through the configured RouterOS CA by default, so you
> must configure the RouterOS host, REST credentials, and an existing signing CA.
> Restrict the dedicated RouterOS user (for example `acme-bot`) to the IP address
> of the Tikra container or host: `/user/add acme-bot address=CONTAINER_IP`.
> Without that restriction, any other host can reuse the stored credentials.

## Contents

<details>
<summary>Table of contents</summary>

- [What you get](#what-you-get)
- [Quick start](#quick-start)
- [Supported ACME clients](#supported-acme-clients)
- [Architecture](#architecture)
- [Docker](#docker)
- [MikroTik container](#mikrotik-container)
- [Configuration](#configuration)
- [Logging](#logging)
- [RouterOS CA provider](#routeros-ca-provider)
- [ACME flow](#acme-flow)
- [Health checks](#health-checks)
- [Validation modes](#validation-modes)
- [FAQ](#faq)
- [Stability](#stability)
- [Development](#development)
- [Project layout](#project-layout)
- [Contributing](#contributing)
- [License](#license)

</details>

## Supported ACME clients

Tikra implements ACME v2 (RFC 8555) and works with standard clients that accept
a custom ACME directory URL. Configure the client with
`http://acme.service.lan:8000/directory` (or your HTTPS URL) and make sure the
client trusts the issuing RouterOS CA where it validates the certificate chain.

- **RouterOS** — built-in `/certificate/add-acme` with `directory-url`. Requires
  RouterOS 7.23 or later; see [MikroTik container](#mikrotik-container) for a
  tested configuration.
- **certbot** — `certbot certonly --server http://acme.service.lan:8000/directory ...`.
  Use a DNS plugin for wildcard certificates.
- **acme.sh** — `acme.sh --issue --server http://acme.service.lan:8000/directory ...`.
- **lego** — `lego --server http://acme.service.lan:8000/directory ... run`.

The ACME protocol does not replace PKI trust: certificates issued by Tikra are
only trusted by systems that trust your RouterOS signing CA. `http-01` also
requires the client's HTTP server to be reachable by Tikra.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg">
  <img src="docs/architecture-light.svg" width="760" alt="Tikra architecture: an ACME client sends ACME v2 requests to Tikra, which validates HTTP-01 or DNS-01 challenges and signs certificates through the RouterOS CA">
</picture>

An ACME client (RouterOS, certbot, acme.sh, or lego) talks to Tikra's ACME v2
endpoints. Tikra validates the `http-01` or `dns-01` challenge and forwards the
validated CSR to RouterOS over REST for signing with the configured CA. The
client then downloads the issued certificate chain from Tikra.

## Docker

Replace the example domains, RouterOS URL, credentials, and CA name before
starting the container.

### With docker run

```bash
docker run -d --name tikra \
  -e TIKRA_BASE_URL=http://acme.service.lan:8000 \
  -e TIKRA_ALLOWED_DOMAINS=*.service.lan,*.home.lan,test.local \
  -e TIKRA_MIKROTIK_URL=http://192.168.88.1 \
  -e TIKRA_MIKROTIK_USER=acme-bot \
  -e TIKRA_MIKROTIK_PASSWORD=SUPER_SECRET \
  -e TIKRA_MIKROTIK_SIGNING_CA_NAME=acme-signing-ca \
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
      - TIKRA_BASE_URL=http://acme.service.lan:8000
      - TIKRA_ALLOWED_DOMAINS=*.service.lan,*.home.lan,test.local
      - TIKRA_MIKROTIK_URL=http://192.168.88.1
      - TIKRA_MIKROTIK_USER=acme-bot
      - TIKRA_MIKROTIK_PASSWORD=SUPER_SECRET
      - TIKRA_MIKROTIK_SIGNING_CA_NAME=acme-signing-ca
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
- the RouterOS signing CA `acme-signing-ca` exists, and the RouterOS REST user
  and group are prepared as described in
  [Preparing RouterOS](#preparing-routeros).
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
/ip/dns/static/add name=acme.service.lan address=172.20.0.2
```

Allow LAN access to the container and container access to the router as your
firewall requires. If you want RouterOS to treat `docker-br` as a LAN interface:

```routeros
/interface/list/member/add list=LAN interface=docker-br
```

If `acme.service.lan` must resolve to the router address instead, add a
destination NAT rule for port `8000`. Make sure RouterOS clients can reach the
container directly or through NAT:

```routeros
/ip/firewall/nat/add chain=dstnat action=dst-nat dst-address=192.168.88.1 \
    dst-port=8000 protocol=tcp to-addresses=172.20.0.2 to-ports=8000
```

### RouterOS REST user

Create the CA provider user restricted to the container address. Tikra's
RouterOS CA group needs the policies described in
[Preparing RouterOS](#preparing-routeros):

```routeros
/user/group/add name=tikra policy=rest-api,api,read,write,sensitive,ftp,policy,test
/user/add name=acme-bot group=tikra address=172.20.0.2 password="SUPER_SECRET"
```

Make sure the RouterOS web service is enabled and reachable from
`172.20.0.2`. Plain HTTP (`TIKRA_MIKROTIK_URL=http://192.168.88.1`) works, but
it sends REST credentials unencrypted. For HTTPS, enable `www-ssl` with a valid
certificate, set `TIKRA_MIKROTIK_URL=https://...`, and mount the issuing CA
certificate into the container.

### Environment and persistent data

Create the environment list and the persistent `/data` mount:

```routeros
/container/envs/add list=tikra-env key=TIKRA_BASE_URL value="http://acme.service.lan:8000"
/container/envs/add list=tikra-env key=TIKRA_DATA_DIR value="/data"
/container/envs/add list=tikra-env key=TIKRA_ALLOWED_DOMAINS value="*.service.lan,*.home.lan,test.local"
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_URL value="http://192.168.88.1"
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_USER value="acme-bot"
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_PASSWORD value="SUPER_SECRET"
/container/envs/add list=tikra-env key=TIKRA_MIKROTIK_SIGNING_CA_NAME value="acme-signing-ca"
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
/tool/fetch url="http://acme.service.lan:8000/directory" output=user as-value
```

`/readyz` must return `{"status":"pass","checks":{"mikrotik":{"status":"pass"}}}`.
You can then configure the RouterOS ACME client:

```routeros
/certificate/add-acme name=tikra-test \
    directory-url="http://acme.service.lan:8000/directory" \
    domain-names=test.service.lan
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

## Configuration

Tikra reads configuration from environment variables and `.env` at startup.

| Variable | Default | Description |
| --- | --- | --- |
| `TIKRA_BASE_URL` | Unset | Required. Public scheme, host, and optional path prefix for ACME URLs and JWS URL verification |
| `TIKRA_LISTEN_HOST` | `0.0.0.0,::` | Comma-separated IPv4/IPv6 addresses for `python -m tikra`. IPv6 brackets are optional. Unset or empty binds separate IPv4 and IPv6-only sockets. An explicit `::` binds IPv6 only |
| `TIKRA_LISTEN_PORT` | `8000` | Uvicorn port for `python -m tikra` and the Docker container entrypoint. Docker Compose publishes the same port on the host |
| `TIKRA_HTTPS_ENABLED` | `false` | Enables a direct HTTPS listener alongside the HTTP listener. Requires `TIKRA_BASE_URL` with `https://` |
| `TIKRA_HTTPS_PORT` | `8443` | HTTPS listener port when direct HTTPS is enabled. Must differ from `TIKRA_LISTEN_PORT` |
| `TIKRA_HTTPS_CERT_MODE` | Unset | Required when HTTPS is enabled: `manual` for supplied PEM files or `auto` to issue and renew a certificate through the RouterOS CA |
| `TIKRA_HTTPS_CERT_FILE` | Unset | Required in `manual` mode. PEM certificate or chain that matches the key, covers the `TIKRA_BASE_URL` hostname, and is not expired |
| `TIKRA_HTTPS_KEY_FILE` | Unset | Required in `manual` mode. Unencrypted PEM private key matching the certificate |
| `TIKRA_PROXY_TRUSTED_HOSTS` | `127.0.0.1,::1` | Comma-separated IP addresses or CIDR networks of trusted reverse proxies. Tikra ignores forwarded client addresses from other sources |
| `TIKRA_DATA_DIR` | `/data` | Writable directory that contains `tikra.db` |
| `TIKRA_ALLOWED_DOMAINS` | Empty | Comma-separated DNS names or `*.` wildcard patterns. A `*.example.test` pattern matches exactly one subdomain label (`www.example.test`) and the wildcard identifier `*.example.test`, not the apex or deeper subdomains. When empty, Tikra allows all DNS names |
| `TIKRA_DNS_RESOLVERS` | Empty | Comma-separated IPv4 or IPv6 DNS resolver addresses. When empty, Tikra uses the system resolvers |
| `TIKRA_CERTIFICATE_VALIDITY_DAYS` | `90` | Default validity period in days for issued certificates. An EAB profile can override it. RouterOS may limit it to the signing CA's remaining validity |
| `TIKRA_SKIP_VALIDATION` | `false` | Marks authorizations ready immediately and disables challenge checks |
| `TIKRA_EAB_ENABLED` | `false` | Requires External Account Binding for new accounts. EAB is always required when skip-validation is true. An existing EAB YAML file takes priority over `TIKRA_EAB_KID` / `TIKRA_EAB_HMAC_KEY` |
| `TIKRA_EAB_CONFIG_PATH` | `/config/eab.yml` | Optional multi-profile EAB YAML path. The file is required when the path is explicitly configured. The file is reloaded when its modification time or size changes. See [External Account Binding profiles](#external-account-binding-profiles) |
| `TIKRA_EAB_KID` | Unset | Simple single-key EAB key identifier. Required when EAB or skip-validation is active and no EAB YAML file is present. Ignored when the YAML file exists |
| `TIKRA_EAB_HMAC_KEY` | Unset | Simple single-key EAB HMAC key, base64url-encoded. Must decode to at least 32 bytes. Required when EAB or skip-validation is active and no EAB YAML file is present. Ignored when the YAML file exists |
| `TIKRA_DEBUG` | `false` | Selects the in-memory test CA instead of RouterOS |
| `TIKRA_CA_PROVIDER` | `routeros` | Certificate signer. Use `routeros` for an existing RouterOS CA. `dummy` is available only in debug mode |
| `TIKRA_MIKROTIK_URL` | Unset | Required with the RouterOS provider (the default). RouterOS host URL with an optional `/rest` path. HTTPS is recommended. Plain HTTP is accepted with a startup warning |
| `TIKRA_MIKROTIK_USER` | Unset | Required with the RouterOS provider (the default). Dedicated RouterOS REST username |
| `TIKRA_MIKROTIK_PASSWORD` | Unset | Required with the RouterOS provider (the default). Password for the RouterOS REST user |
| `TIKRA_MIKROTIK_SIGNING_CA_NAME` | Unset | Required with the RouterOS provider (the default). Name of the CA already installed on RouterOS. RouterOS uses it to sign CSRs after ACME validation |
| `TIKRA_MIKROTIK_TLS_CA_FILE` | Unset | PEM CA certificate or bundle that issued the certificate for RouterOS's HTTPS service. Tikra uses it to verify the REST connection. It is unrelated to the ACME certificate-signing CA. If unset, Tikra uses the system trust store |
| `TIKRA_MIKROTIK_TLS_VERIFY` | `true` | Whether Tikra verifies the RouterOS HTTPS certificate for REST requests. Set it to `false` only on trusted private or testing networks |
| `TIKRA_LOG_LEVEL` | `INFO` | Base log level for Tikra: `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL` |
| `TIKRA_LOG_LEVELS` | Empty | Optional comma-separated per-component overrides in `logger=LEVEL` format, for example `tikra.auth=DEBUG,tikra.validation=DEBUG` |

Boolean values use `true` or `false`. List values use commas and ignore surrounding whitespace.

`TIKRA_LISTEN_HOST` accepts a comma-separated list of IPv4 and IPv6 literals,
for example `0.0.0.0`, `::`, `[::]`,
`172.16.43.2,fd00:16:43::2`, or
`127.0.0.1,172.16.43.2,[fd00:16:43::2]`. Tikra rejects hostnames, CIDR
networks, and scoped IPv6 addresses. The plain `uvicorn` CLI with `--host` still binds
only one address. Use `python -m tikra` for configured multi-address listeners.

When Tikra is behind a reverse proxy, set `TIKRA_PROXY_TRUSTED_HOSTS` to the
proxy's source IP address or network (for example, `172.20.0.0/16` for a
dedicated Docker network). Tikra then uses the proxy's `X-Forwarded-For` and
`X-Forwarded-Proto` headers, so `request.client.host` reflects the original
client. Do not trust all addresses. Configure only networks from which your
reverse proxy connects.

In production behind a reverse proxy, set `TIKRA_BASE_URL` to the public
`https://` URL, even if the proxy connects to Tikra over HTTP. Do not expose an
HTTP listener for the ACME hostname. If the proxy must accept HTTP on that
hostname, return `403` or `404` rather than redirecting to HTTPS.

### Direct HTTPS without a reverse proxy

For a single-instance setup without a reverse proxy, set
`TIKRA_HTTPS_ENABLED=true`. Tikra then opens an HTTPS listener on
`TIKRA_HTTPS_PORT` (default `8443`) in addition to the HTTP listener on
`TIKRA_LISTEN_PORT`. Set `TIKRA_BASE_URL` to the public HTTPS URL, for example:

```env
TIKRA_BASE_URL=https://ra.example.test:8443
TIKRA_HTTPS_ENABLED=true
TIKRA_HTTPS_PORT=8443
TIKRA_HTTPS_CERT_MODE=auto
```

`TIKRA_HTTPS_CERT_MODE` selects how Tikra gets the certificate:

- `manual` mode reads the certificate from `TIKRA_HTTPS_CERT_FILE` and the
  private key from `TIKRA_HTTPS_KEY_FILE`. Both PEM files must exist and be
  readable at startup. The certificate chain must cover the `TIKRA_BASE_URL`
  hostname. Tikra accepts DNS names, wildcards, and IP addresses. The
  certificate must match the private key. Tikra rejects an expired certificate.

  Tikra does not support encrypted private keys. If the key requires a
  passphrase, Tikra fails startup with an explicit error. RouterOS
  `/certificate/export-certificate` requires a passphrase to export a private
  key, and it writes the key as an encrypted PKCS#8 key. Decrypt it to an
  unencrypted PEM key before you use `manual` mode.

  Tikra does not rewrite or reload these files. To apply a replacement
  certificate, update the files and restart Tikra.
- `auto` mode: Tikra issues the interface certificate through the
  configured RouterOS CA provider. It generates an RSA 2048-bit key and a
  CSR for the `TIKRA_BASE_URL` hostname, then signs the CSR through the
  existing RouterOS REST provider. The files go under
  `<TIKRA_DATA_DIR>/https/`: `interface.key` (mode `0600`) and `interface.crt`
  (the certificate chain). This mode requires `TIKRA_CA_PROVIDER=routeros` and
  a DNS hostname in `TIKRA_BASE_URL`, not an IP address.

In `auto` mode, Tikra reuses an existing certificate while more than one
third of its lifetime remains. When one third or less remains, Tikra tries to
renew the certificate. Tikra adapts the renewal check interval to the
certificate lifetime. It checks long-lived certificates at most every 12 hours.
It also checks shorter-lived certificates proportionally more often.

When renewal succeeds, Tikra updates the certificate file atomically and
reloads the TLS context without a server restart. If renewal fails while the
existing certificate is still valid, Tikra keeps serving it and tries again
later. If no valid certificate exists and issuance fails, Tikra stops startup
with an error.

RouterOS certificate conflict handling still applies. Tikra revokes a previous
Tikra certificate with the same common name before it re-issues. If a
certificate not created by Tikra conflicts, issuance fails with an actionable
error.

The HTTP listener remains available alongside HTTPS. You decide whether to
publish only the HTTPS port or block the HTTP port at the firewall. Tikra does
not redirect HTTP requests to HTTPS.

> [!IMPORTANT]
> When `TIKRA_SKIP_VALIDATION=true`, Tikra automatically requires EAB and keeps domain allowlisting active. Use skip-validation mode only for trusted testing.

Keep `.env` out of source control. Git ignores it and `config/eab.yml`, and the files may contain EAB secrets.

### External Account Binding profiles

EAB has three modes:

1. **Disabled (default):** `TIKRA_EAB_ENABLED=false`. Registration does not
   require EAB. Orders use `TIKRA_CERTIFICATE_VALIDITY_DAYS` and
   `TIKRA_ALLOWED_DOMAINS` for every account.
2. **Simple single-key EAB:** `TIKRA_EAB_ENABLED=true`, no EAB YAML file
   exists, and `TIKRA_EAB_KID` and `TIKRA_EAB_HMAC_KEY` are both set. Accounts
   must present a valid EAB binding for that key, and Tikra stores the `kid` on
   the account.
3. **Multi-profile EAB:** `TIKRA_EAB_ENABLED=true` and an EAB YAML file exists
   at `TIKRA_EAB_CONFIG_PATH` (default `/config/eab.yml`). The YAML file takes
   priority over `TIKRA_EAB_KID` and `TIKRA_EAB_HMAC_KEY`; ignored env keys log
   a warning. An explicitly configured path that does not exist is a startup
   error.

`TIKRA_SKIP_VALIDATION=true` always requires EAB and uses the same YAML and
env-key selection rules. Without EAB credentials or a YAML file, startup fails.

Copy `config/eab.example.yml` to `config/eab.yml`, replace every `hmac_key`
with a base64url-encoded secret, and mount it into the container:

```yaml
services:
  tikra:
    volumes:
      - ./config:/config:ro
```

Each profile has:

- `kid` (required): non-empty, unique, case-sensitive key identifier.
- `hmac_key` (required): base64url-encoded HMAC key that must decode to at least
  32 bytes. Never commit real keys.
- `days_valid` (optional): positive certificate lifetime in days. When omitted,
  Tikra uses `TIKRA_CERTIFICATE_VALIDITY_DAYS`.
- `allowed_domains` (optional): list of DNS names or `*.` wildcard patterns.
  A non-empty list replaces `TIKRA_ALLOWED_DOMAINS` for accounts bound to that
  profile. Omit it or set `[]` to inherit `TIKRA_ALLOWED_DOMAINS`.

The YAML file is validated strictly at startup: unknown keys, duplicate keys,
duplicate `kid` values, an empty `profiles` list, invalid base64url keys, and
invalid domain patterns are errors. The file is watched for modification-time
or size changes on `newAccount`, `newOrder`, and `finalize` requests without a
restart. A valid change replaces the active profiles. An invalid reload keeps
the last valid profiles and logs an error. Deleting the file removes all
profiles until it is recreated.

Account and order behavior:

- `newAccount` requires a valid EAB binding for one active profile when
  creating an account. Tikra stores the profile `kid` on the account. Existing
  accounts are returned idempotently without checking EAB again; legacy
  accounts without a stored `kid` must present a valid EAB binding once to bind
  one. An account whose profile was removed is rejected with `unauthorized`.
- `newOrder` and `finalize` require the account's stored `kid` to exist in the
  active profiles. Removed or missing profiles are rejected with `unauthorized`.
  `newOrder` enforces the profile's effective domain allowlist, and certificate
  signing uses the profile's `days_valid`.

## Logging

Tikra writes logs to standard error. The container and service manager collect
and rotate them. Tikra does not create log files. Each line has a UTC timestamp,
level, logger name, request ID, and `key=value` fields.

Every HTTP response has an `X-Request-ID` header. Use that ID to follow one
request from the access log through JWS authentication, challenge validation,
business state changes, and CA signing. Tikra generates the ID itself and
ignores client-supplied values.

Use `TIKRA_LOG_LEVEL` for the default verbosity and `TIKRA_LOG_LEVELS` to enable
details for selected components without enabling DEBUG everywhere. Logging
configuration is separate from `TIKRA_DEBUG`, so diagnostic logging does not
select the test CA or weaken validation.

| Logger | Contents |
| --- | --- |
| `tikra.http` | Access log, ACME error type, and per-request `X-Request-ID` correlation |
| `tikra.auth` | JWS envelope, protected header, URL, nonce, account lookup, signature, and EAB checks |
| `tikra.validation` | Domain allowlist decision, HTTP-01 and DNS-01 checks, outcome, and duration |
| `tikra.acme` | Account, order, authorization, challenge, certificate issuance, download, and revocation events |
| `tikra.ca` | CA signing and RouterOS REST call results and durations |
| `tikra.app` | Startup, shutdown, and warnings for unsafe configuration |

Typical levels:

- `ERROR` records server-side failures such as CA signing, revocation, or
  unexpected request failures. Expected ACME client errors use `INFO`.
- `WARNING` records configuration that needs operator attention, such as plain
  HTTP in production or enabled skip-validation mode.
- `INFO` records every completed request, final authentication and validation
  results, and business state changes.
- `DEBUG` records the ordered checks inside authentication, domain validation,
  CA calls, and client IP addresses.

For example, to keep routine logs concise while tracing authentication, domain
validation, and CA operations in detail:

```env
TIKRA_LOG_LEVEL=INFO
TIKRA_LOG_LEVELS=tikra.auth=DEBUG,tikra.validation=DEBUG,tikra.ca=DEBUG
```

Tikra does not log raw JWS envelopes or signatures, Replay-Nonce values,
private or public JWK material, EAB secrets, challenge tokens, or expected DNS
TXT values. It also does not log CSR or certificate contents, account contacts,
RouterOS credentials, or raw RouterOS response bodies. Logs include domains,
resource IDs, account IDs, outcomes, and timings.

Client IP addresses appear only at `DEBUG`. Do not enable request-body logging
in a reverse proxy unless you review the credential and personal-data exposure
first.

If you start Uvicorn directly, pass `--no-access-log` yourself; the Docker
entrypoint already does this.

## RouterOS CA provider

Tikra signs through an existing RouterOS CA by default. Set the RouterOS URL,
REST credentials, and the name of that CA. Tikra still runs the ACME flow and
sends each validated CSR to RouterOS for signing. Tikra does not create or
manage the RouterOS CA.

For local development, set `TIKRA_DEBUG=true` to select the in-memory
`DummyCAProvider`. This setting overrides `TIKRA_CA_PROVIDER`. At startup,
Tikra rejects `TIKRA_CA_PROVIDER=dummy` unless debug mode is on.

### Preparing RouterOS

Configure the following objects before starting Tikra with the RouterOS provider:

1. Create a CA certificate in the RouterOS certificate store, or use an existing
   CA that you control. This certificate is the root/signing CA. The CA name in
   `TIKRA_MIKROTIK_SIGNING_CA_NAME` must match the certificate exactly. Tikra
   does not create or replace the root CA.
2. Create a separate RouterOS user for Tikra, and set `TIKRA_MIKROTIK_USER` and
   `TIKRA_MIKROTIK_PASSWORD`. Always restrict the user to the IP address of the
   Tikra container or host in the user's `address` field, so no other host can
   use the credentials:

> [!WARNING]
> Without the `address=CONTAINER_IP` restriction, a leaked RouterOS user
> password grants full REST access to the CA from any network host.

   ```routeros
   /user/add acme-bot address=CONTAINER_IP name=acme-bot password=... group=tikra
   ```

3. Create a dedicated group or use an existing group with these policies:
   `rest-api`, `api`, `read`, `write`, `sensitive`, `ftp`, `policy`, and `test`.
   Assign the group to the Tikra REST user.

   These policies cover the REST operations that Tikra uses. Tikra lists and
   exports certificates, signs and revokes certificates, and uploads, reads, and
   deletes temporary CSR and exported files.
4. Enable the HTTPS REST API on a private address or dedicated management
   interface. Set `TIKRA_MIKROTIK_URL` to the `https://<host>` or
   `https://<host>/rest` URL. Restrict access to the Tikra host with RouterOS
   firewall rules. Tikra accepts a plain `http://` RouterOS URL and logs a
   startup warning. Use plain HTTP only on a trusted private or testing
   network, because REST credentials would travel unencrypted.
5. Install a trusted certificate for the RouterOS HTTPS service. Generate or
   import a server certificate for the RouterOS management hostname, or issue it
   with the root CA used by your private PKI. The certificate must match the
   hostname in `TIKRA_MIKROTIK_URL`. Tikra verifies the RouterOS HTTPS
   certificate by default.
6. Check whether the certificate for the RouterOS HTTPS service chains to a
   private CA that is not in the system trust store. If it does, set
   `TIKRA_MIKROTIK_TLS_CA_FILE` to a PEM file containing that CA certificate or
   its CA bundle.

   This file lets Tikra verify RouterOS's HTTPS identity. It is separate from
   `TIKRA_MIKROTIK_SIGNING_CA_NAME`, which selects the CA that RouterOS uses to
   sign ACME-validated CSRs. When the RouterOS HTTPS certificate chains to a CA
   that the system trusts, leave the file unset. Do not include credentials in
   `TIKRA_MIKROTIK_URL`. On a trusted private or testing network only, set
   `TIKRA_MIKROTIK_TLS_VERIFY=false` to disable TLS verification for requests to
   RouterOS.

The TLS setup for RouterOS REST is separate from ACME challenge validation. The
ACME server and the configured domain infrastructure provide HTTP-01 and DNS-01
trust and reachability. The root CA stored on RouterOS does not affect those
checks.

Tikra uses these REST operations:

- list certificates
- upload a temporary CSR file
- sign a certificate request with the configured CA
- revoke an issued certificate by its Tikra name prefix
- revoke conflicting Tikra certificates before re-issuing for the same name
- export the leaf and CA certificates
- read exported certificate files
- remove temporary CSR and exported files

RouterOS limits `/file` text contents to under 60 KiB and `/file/read` responses
to 32 KiB per request. RouterOS retains issued certificates in its certificate
store, including revoked certificates. Tikra removes only its temporary CSR and
exported files. Tikra does not delete certificates from RouterOS, so revocation
keeps working for certificates that RouterOS reports as in use.

RouterOS rejects a signing request when its certificate store already has a
valid certificate with the same common name. Before it retries, Tikra revokes
only certificates it created itself: names matching its `tikra-` certificate
prefix with the same common name. Certificates created by RouterOS's own ACME client or
managed manually are never revoked automatically. If a conflicting certificate
does not belong to Tikra, issuance fails with the ACME error
`rejectedIdentifier`. The problem detail lists the conflicting certificate names
so an operator can remove or revoke the certificate manually.

## ACME flow

Tikra implements this flow:

1. `GET /directory` describes the nonce, account, order, revocation, and `key-change` endpoints, plus directory metadata.
2. `HEAD` or `GET /new-nonce` issues a fresh Replay-Nonce.
3. `POST /new-acct` creates or retrieves an account.
4. `POST /key-change` rolls over the account key.
5. `POST /new-order` creates a pending order and authorization challenges.
6. `POST /challenge/{public_id}` performs `http-01` or `dns-01` validation.
7. `POST /order/{public_id}/finalize` validates the CSR and requests certificate issuance.
8. `POST /cert/{public_id}` downloads the PEM certificate chain.
9. `POST /revoke-cert` revokes a certificate issued by Tikra.

Public resource URLs use an opaque 32-character hexadecimal `public_id`
(UUID4 without hyphens) for accounts, orders, authorizations, and challenges.
Internal integer IDs are not accepted in URLs. Tikra migrates existing
databases on startup and assigns `public_id` values.

ACME POST operations use JWS. New-account requests carry a `jwk`, and most later
requests carry an account `kid`. Revocation accepts either the issuing
account's `kid` or a `jwk` matching the certificate's public key. The payload
contains the base64url-encoded DER certificate and may include a revocation
`reason` from RFC 5280.

The directory always includes `meta.externalAccountRequired` with the value
matching the EAB configuration. The `/key-change` endpoint implements RFC 8555
Section 7.3.5: the client signs the outer JWS with the current account key and
the inner JWS with the new key. The request must match the account URL
and current account key. On success, the account ID, orders, and authorizations
remain intact, and the old account key can no longer authenticate requests. If
the new key already belongs to another account, Tikra returns `409 Conflict`
with that account's URL in the `Location` header.

A successful key rollover returns an empty `200` response. A successful
revocation also returns an empty `200` response. A repeated revocation returns
`alreadyRevoked`. Tikra treats the revocation reason as an advisory hint.
RouterOS's `issued-revoke` operation does not accept a reason value.

After signing, Tikra matches the new RouterOS certificate to the order's CSR.
It sets the certificate name to `tikra-{public_id[:12]}-{first_domain}`, using
the first 12 hexadecimal characters of the order's public ID. To revoke a
certificate, Tikra finds the name prefix from the order that issued it. This
avoids ambiguity when a certificate's common name differs from its SANs.

The order public ID is random, so the certificate name does not repeat after
you recreate Tikra's database. This also keeps new orders from colliding with
old RouterOS certificate names. Legacy numeric Tikra certificate names are still
recognized as Tikra-owned during conflict cleanup.

RouterOS refuses to sign a CSR when a valid certificate with the same common
name already exists. In that case, Tikra revokes the conflicting Tikra
certificates and retries the signing request once. This lets renewal and
re-issuance work on the same domain without removing RouterOS certificate
entries manually. It still works after you recreate Tikra's state. Tikra marks
superseded orders it knows about as revoked, so their `/revoke-cert` requests
return `alreadyRevoked`. If the remaining conflict is with a certificate not
created by Tikra, Tikra returns `rejectedIdentifier` with the conflicting
certificate names in the problem detail.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/directory` | Directory resource |
| `HEAD`, `GET` | `/new-nonce` | Replay-Nonce |
| `POST` | `/new-acct` | Create or retrieve an account |
| `POST` | `/key-change` | Roll over the account key |
| `POST` | `/new-order` | Create an order |
| `POST` | `/order/{public_id}` | POST-as-GET order status |
| `POST` | `/authz/{public_id}` | POST-as-GET authorization |
| `POST` | `/challenge/{public_id}` | Start challenge validation |
| `POST` | `/order/{public_id}/finalize` | Validate CSR and issue certificate |
| `POST` | `/cert/{public_id}` | Download certificate chain |
| `POST` | `/revoke-cert` | Revoke a certificate |
| `GET` | `/livez` | Process liveness check |
| `GET` | `/readyz` | Readiness check, including RouterOS connectivity |

## Health checks

`GET /livez` returns `200 OK` with `application/json` when the process is
running:

```json
{"status": "ok"}
```

`GET /readyz` checks connectivity and authentication against RouterOS with
`GET /system/resource` and returns `application/health+json`. When RouterOS is
reachable, the response is `200 OK`:

```json
{
  "status": "pass",
  "checks": {
    "mikrotik": {"status": "pass"}
  }
}
```

When the check fails, the response is `503 Service Unavailable`:

```json
{
  "status": "fail",
  "checks": {
    "mikrotik": {"status": "fail", "output": "connection refused"}
  }
}
```

In debug mode with the dummy CA provider, the `mikrotik` check always passes.
Both endpoints send `Cache-Control: no-store`. Like all responses, they also
include a `Replay-Nonce` header and an `X-Request-ID` header.

## Validation modes

### Standard validation

With `TIKRA_SKIP_VALIDATION=false`, each non-wildcard authorization contains `http-01` and `dns-01` challenges. Wildcard authorizations contain only `dns-01`.

The HTTP validator requires:

```text
http://<domain>/.well-known/acme-challenge/<token>
```

to return the exact account key authorization.

The DNS validator computes the RFC 8555 key authorization digest and checks a TXT record at:

```text
_acme-challenge.<domain>
```

### Skip-validation mode

With `TIKRA_SKIP_VALIDATION=true`, Tikra marks newly created authorizations and orders ready immediately. Tikra requires EAB credentials or an EAB YAML profile and still enforces the domain allowlist.

Use this mode only in isolated or trusted environments.

## FAQ

### Is Tikra a replacement for Let's Encrypt?

No. Tikra is a self-hosted ACME Registration Authority, not a publicly trusted
certificate authority. It lets ACME clients obtain certificates signed by your
own MikroTik RouterOS CA. Those certificates are trusted only on systems that
trust that CA.

### Can I use certbot, acme.sh, or lego with Tikra?

Yes. Point the client at Tikra's `/directory` URL, for example
`http://acme.service.lan:8000/directory`. See
[Supported ACME clients](#supported-acme-clients).

### Does Tikra support wildcard certificates?

Yes, with `dns-01` validation. Wildcard authorizations contain only the `dns-01`
challenge; see [Validation modes](#validation-modes).

### Which RouterOS versions are supported?

RouterOS 7.23 or later is required to run Tikra as a RouterOS container. The
container configuration is tested on RouterOS 7.24.8 CHR arm64.

### How do clients trust certificates issued by my RouterOS CA?

Import your RouterOS root CA certificate into the trust store of every system
that must trust the issued certificates. Issued certificate chains include the
RouterOS CA, but clients still need to trust that root.

### Does Tikra support External Account Binding?

Yes. Set `TIKRA_EAB_ENABLED=true` with `TIKRA_EAB_KID` and
`TIKRA_EAB_HMAC_KEY` for a single profile, or provide a multi-profile file at
`TIKRA_EAB_CONFIG_PATH` (default `/config/eab.yml`); see
[External Account Binding profiles](#external-account-binding-profiles).

### Is Tikra production-ready?

Tikra is in beta (`v1.3.0-beta.2`). Test it in a lab, back up
`<TIKRA_DATA_DIR>/tikra.db`, and review [SECURITY.md](SECURITY.md) before
exposing it to other systems. See [Stability](#stability).

## Stability

Tikra is currently in **beta** (`v1.3.0-beta.2`). Configuration and APIs may
change between beta releases; test upgrades in a lab and back up your database.
See [Releases](https://github.com/XpycTee/Tikra/releases) for changelogs.

## Development

Run the complete test suite:

```bash
.venv/bin/python -m pytest -q
```

Run one test module:

```bash
.venv/bin/python -m pytest -q tests/test_acme_flow.py
```

Filter tests by name:

```bash
.venv/bin/python -m pytest -q tests/test_acme_flow.py -k "new_account"
```

Tests use `tmp_path` or in-memory/temporary databases. Avoid running test fixtures against `/data/tikra.db`.

## Project layout

- `tikra/main.py`: application setup, lifespan, middleware, and dependency state
- `tikra/api/`: ACME routes and JWS request dependencies
- `tikra/core/`: configuration, security, CSR validation, and ACME errors
- `tikra/db/`: SQLAlchemy models and async SQLite helpers
- `tikra/services/`: challenge checks and CA providers
- `tests/`: pytest suite
- `example.env`: example environment configuration
- `Dockerfile`, `docker-compose.yml`, and `.dockerignore`: container build and run configuration
- `docker-entrypoint.sh`: startup configuration and data-directory checks

## Contributing

Contributions are welcome. Open an issue or submit a pull request, and read
[CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow. Report security
issues privately as described in [SECURITY.md](SECURITY.md).

<details>
<summary>Support the project financially</summary>

- USDT (TON network): `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`
- USDT (TRC20 network): `TH6CTQm3Hzuz4mswgDm5Bu5BkScUmp7mjz`
- Gram: `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`

</details>

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for the full text.
