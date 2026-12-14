# Tikra

Tikra is a lightweight ACME Registration Authority (RA) built with FastAPI. It implements the core ACME v2 flow for account registration, orders, authorizations, challenge validation, CSR finalization, and certificate download.

> [!WARNING]
> Tikra signs certificates through the configured RouterOS CA by default. The
> RouterOS host, REST credentials, and an existing signing CA must be configured.
> The in-memory `DummyCAProvider` is available only when `TIKRA_DEBUG=true` and
> is intended for testing, not production certificate issuance.

## Features

- ACME v2 directory, nonce, account, order, authorization, challenge, and certificate endpoints
- JWS/JWK authentication with Replay-Nonce protection
- Optional EAB verification for account registration
- `http-01` and `dns-01` domain ownership checks
- Optional DNS name allowlisting, including wildcard patterns
- Async SQLite storage with WAL and foreign-key enforcement
- CSR signature and DNS SAN validation
- ACME-compatible problem responses

## Prerequisites

- Python 3
- A writable local directory for SQLite storage
- DNS or HTTP connectivity for challenge validation

## Getting started

Create a virtual environment and install the development dependencies:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements-dev.txt
```

Copy the example configuration:

```bash
cp example.env .env
```

Set a public base URL and a writable data directory. RouterOS is the default
CA provider, so configure its URL, credentials, and CA name as described below.
For local development, set `TIKRA_DEBUG=true` to use the in-memory test CA
instead:

```env
TIKRA_BASE_URL=http://localhost:8000
TIKRA_DATA_DIR=./data
TIKRA_ALLOWED_DOMAINS=*.home.lan,test.local
TIKRA_SKIP_VALIDATION=false
TIKRA_DEBUG=true
```

Start the server:

```bash
.venv/bin/uvicorn tikra.main:app --reload --host 127.0.0.1 --port 8000
```

The directory is available at `http://localhost:8000/directory`.

## Docker

Docker Compose reads application settings from `.env`. Create it from the
example and configure the public base URL and RouterOS CA credentials (or
intentionally enable debug mode for local testing):

```bash
cp example.env .env
```

Build and start Tikra:

```bash
docker compose up --build -d
docker compose logs -f tikra
```

The container listens on `[::]:8000` by default. On systems with dual-stack
IPv6 sockets, this accepts both IPv6 and IPv4 connections. Set
`TIKRA_LISTEN_HOST` and `TIKRA_LISTEN_PORT` in `.env` to change the listener;
Compose publishes the configured port on the host as well. Compose sets
`TIKRA_DATA_DIR=/data` and stores the SQLite database in the persistent
`tikra-data` volume. Stopping the service with `docker compose down` keeps the
database; remove the volume only when you intend to delete that data. The image
runs as a non-root user and does not include `.env` or other local data.

The container entrypoint validates the same application settings used by
Tikra, then checks that its data directory can be created and written before
starting Uvicorn. Invalid configuration or an unwritable data directory stops
startup with an error.

### Publishing a release image

Pushing a tag in `vMAJOR.MINOR.PATCH` format (for example, `v1.2.3`) starts the
GitHub Actions workflow that builds and publishes `linux/amd64` and
`linux/arm64` images to `ghcr.io/<owner>/tikra`. Stable releases get the image
tags `1.2.3`, `1.2`, `1`, and `latest`.

Pre-releases are also supported, for example `v1.2.3-beta.1` or `v1.2.3-rc.1`.
They are published with their exact version tag (such as `1.2.3-rc.1`) and
never update `latest` or the stable version tags. The workflow uses the
repository's `GITHUB_TOKEN` to publish to GitHub Container Registry.

## Configuration

Configuration is read from environment variables and `.env` at application startup.

| Variable | Default | Description |
| --- | --- | --- |
| `TIKRA_BASE_URL` | Required | Public scheme, host, and optional path prefix used in ACME URLs and JWS URL verification |
| `TIKRA_LISTEN_HOST` | `::` (Docker) | Uvicorn bind address used by the container entrypoint; the IPv6 wildcard address accepts IPv4 too when the system has dual-stack IPv6 sockets enabled |
| `TIKRA_LISTEN_PORT` | `8000` (Docker) | Uvicorn port used by the container entrypoint; Docker Compose publishes the same port on the host |
| `TIKRA_PROXY_TRUSTED_HOSTS` | `127.0.0.1,::1` | Comma-separated IP addresses or CIDR networks of trusted reverse proxies; forwarded client addresses are ignored from other sources |
| `TIKRA_DATA_DIR` | `/data` | Writable directory containing `tikra.db` |
| `TIKRA_ALLOWED_DOMAINS` | Empty; allow all | Comma-separated DNS names or wildcard patterns |
| `TIKRA_DNS_RESOLVERS` | Empty; system resolvers | Comma-separated IPv4 or IPv6 DNS resolver addresses |
| `TIKRA_CERTIFICATE_VALIDITY_DAYS` | `90` | Validity period in days for issued certificates; RouterOS may limit this to the signing CA's remaining validity |
| `TIKRA_SKIP_VALIDATION` | `false` | Marks authorizations ready immediately and disables challenge checks |
| `TIKRA_EAB_ENABLED` | `false` | Requires External Account Binding for new accounts |
| `TIKRA_EAB_KID` | Required when EAB is enabled or skip-validation is true | External Account Binding key identifier |
| `TIKRA_EAB_HMAC_KEY` | Required when EAB is enabled or skip-validation is true | Base64url-encoded External Account Binding HMAC key |
| `TIKRA_DEBUG` | `false` | Selects the in-memory test CA instead of RouterOS |
| `TIKRA_CA_PROVIDER` | `routeros` | Certificate signer: `routeros` for an existing RouterOS CA; `dummy` is available only in debug mode |
| `TIKRA_MIKROTIK_URL` | Required with RouterOS provider (the default) | RouterOS HTTPS host URL, optionally ending in `/rest` |
| `TIKRA_MIKROTIK_USER` | Required with RouterOS provider (the default) | Dedicated RouterOS REST username |
| `TIKRA_MIKROTIK_PASSWORD` | Required with RouterOS provider (the default) | Password for the RouterOS REST user |
| `TIKRA_MIKROTIK_SIGNING_CA_NAME` | Required with RouterOS provider (the default) | Name of the CA already installed on RouterOS, used to sign CSRs after ACME validation |
| `TIKRA_MIKROTIK_TLS_CA_FILE` | Unset | PEM CA certificate or bundle that issued RouterOS's HTTPS service certificate, used to verify Tikra's REST connection; unrelated to the ACME certificate-signing CA. If unset, the system trust store is used |
| `TIKRA_MIKROTIK_TLS_VERIFY` | `true` | Whether to verify RouterOS's HTTPS certificate for Tikra's REST requests; set to `false` only on trusted private or testing networks |

Boolean values use `true` or `false`. List values are comma-separated and ignore surrounding whitespace.

When Tikra is behind a reverse proxy, set `TIKRA_PROXY_TRUSTED_HOSTS` to the
proxy's source IP address or network (for example, `172.20.0.0/16` for a
dedicated Docker network). Tikra then uses the proxy's `X-Forwarded-For` and
`X-Forwarded-Proto` headers so `request.client.host` reflects the original
client. Do not trust all addresses; only configure networks from which your
reverse proxy connects.

In production behind a reverse proxy, set `TIKRA_BASE_URL` to the public
`https://` URL, even if the proxy connects to Tikra over HTTP. Do not expose an
HTTP listener for the ACME hostname; if the proxy must accept HTTP on that
hostname, return `403` or `404` rather than redirecting to HTTPS.

> [!IMPORTANT]
> `TIKRA_SKIP_VALIDATION=true` automatically requires EAB and domain allowlisting remains active. Treat skip-validation mode as trusted testing only.

Keep `.env` out of source control. It is ignored by Git and may contain EAB secrets.

### RouterOS CA provider

RouterOS is the default CA provider. Provide the RouterOS URL, REST credentials,
and the name of an existing CA. Tikra continues to run the ACME flow and sends
the validated CSR to RouterOS for signing. The RouterOS CA is not created or
managed by Tikra.

For local development, set `TIKRA_DEBUG=true` to select the in-memory
`DummyCAProvider`; this overrides `TIKRA_CA_PROVIDER`. Selecting
`TIKRA_CA_PROVIDER=dummy` without debug mode is rejected at startup.

#### Preparing RouterOS

Configure the following objects before starting Tikra with the RouterOS provider:

1. **Create or identify the root/signing CA.** Create a CA certificate in the
   RouterOS certificate store, or use an existing CA that you control. The CA
   name configured in `TIKRA_MIKROTIK_SIGNING_CA_NAME` must match this certificate
   exactly. Tikra does not create or replace the root CA.
2. **Create a dedicated REST user.** Create a separate RouterOS user for Tikra
   and set `TIKRA_MIKROTIK_USER` and `TIKRA_MIKROTIK_PASSWORD`.
3. **Assign RouterOS rights.** Create a dedicated group or use an existing group
   with these policies: `rest-api`, `api`, `read`, `write`, `sensitive`, `ftp`,
   `policy`, and `test`. Assign the group to the Tikra REST user.

   These policies cover the REST operations used by Tikra: certificate listing,
   signing and revocation, certificate export, and temporary CSR/exported-file
   upload, read, and delete.
4. **Enable the HTTPS REST API.** Configure RouterOS HTTPS on a private address
   or dedicated management interface, and set `TIKRA_MIKROTIK_URL` to its
   `https://<host>` or `https://<host>/rest` URL. Restrict access to the Tikra
   host with RouterOS firewall rules.
5. **Install a trusted certificate for the RouterOS HTTPS service.** Generate or
   import a server certificate for the RouterOS management hostname, or issue it
   with the root CA used by your private PKI. The certificate must match the
   hostname in `TIKRA_MIKROTIK_URL`. Tikra performs HTTPS certificate
   verification and does not disable it.
6. **Configure trust for Tikra.** If the RouterOS HTTPS service certificate is
   signed by a private CA that is not in the system trust store, set
   `TIKRA_MIKROTIK_TLS_CA_FILE` to a PEM file containing that CA certificate
   (or its CA bundle). This file lets Tikra verify RouterOS's HTTPS identity;
   it is separate from `TIKRA_MIKROTIK_SIGNING_CA_NAME`, which selects the CA
   RouterOS uses to sign ACME-validated CSRs. Leave the file unset when the
   RouterOS HTTPS certificate chains to a CA trusted by the system. Do not pass
   `TIKRA_MIKROTIK_URL` credentials in the URL. Set
   `TIKRA_MIKROTIK_TLS_VERIFY=false` to disable TLS verification for requests
   to RouterOS, but do this only on a trusted private or testing network.

The TLS setup for RouterOS REST is separate from ACME challenge validation.
HTTP-01 and DNS-01 trust and reachability are provided by the ACME server and
the configured domain infrastructure; they are not determined by the root CA
stored on RouterOS.

Tikra uses these REST operations:

- list certificates;
- upload a temporary CSR file;
- sign a certificate request with the configured CA;
- revoke an issued certificate by its Tikra name prefix;
- export the leaf and CA certificates;
- read exported certificate files;
- remove temporary CSR and exported files.

RouterOS limits `/file` text contents to under 60 KiB and `/file/read` responses
to 32 KiB per request. RouterOS retains issued certificates in its certificate
store; Tikra removes its temporary CSR and exported files.

## ACME flow

The current endpoints implement the following flow:

1. `GET /directory` describes the nonce, account, order, and revocation endpoints.
2. `HEAD` or `GET /nonce` issues a fresh Replay-Nonce.
3. `POST /account` creates or retrieves an account.
4. `POST /order` creates a pending order and authorization challenges.
5. `POST /challenge/{challenge_id}` performs `http-01` or `dns-01` validation.
6. `POST /order/{order_id}/finalize` validates the CSR and requests certificate issuance.
7. `POST /cert/{order_id}` downloads the PEM certificate chain.
8. `POST /revokeCert` revokes a certificate issued by Tikra.

ACME POST operations use JWS. New-account requests carry a `jwk`; most later
requests carry an account `kid`. Revocation accepts either the issuing
account's `kid` or a `jwk` matching the certificate's public key. Its payload
contains the base64url-encoded DER certificate and may include a revocation
`reason` from RFC 5280. A successful request returns an empty `200` response.
Repeating a successful request returns `alreadyRevoked`. The reason is treated
as an advisory hint; RouterOS's `issued-revoke` operation does not accept a
reason value.

After signing, Tikra matches the new RouterOS certificate to its CSR and sets
its name to `tikra-{order_id}-{first_domain}`. It revokes by finding that
order's name prefix. This avoids ambiguity when a certificate's common name is
different from its SANs. Revocation is available for certificates issued with
this naming scheme; certificates issued before this feature are not found by
CN.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/directory` | Directory resource |
| `HEAD`, `GET` | `/nonce` | Replay-Nonce |
| `POST` | `/account` | Create or retrieve an account |
| `POST` | `/order` | Create an order |
| `POST` | `/order/{order_id}` | POST-as-GET order status |
| `POST` | `/authz/{authz_id}` | POST-as-GET authorization |
| `POST` | `/challenge/{challenge_id}` | Start challenge validation |
| `POST` | `/order/{order_id}/finalize` | Validate CSR and issue certificate |
| `POST` | `/cert/{order_id}` | Download certificate chain |
| `POST` | `/revokeCert` | Revoke a certificate |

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

With `TIKRA_SKIP_VALIDATION=true`, newly created authorizations and orders are immediately marked ready. EAB credentials are required, and `TIKRA_ALLOWED_DOMAINS` is still enforced.

Use this mode only in isolated or trusted environments.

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

- `tikra/main.py` - application setup, lifespan, middleware, and dependency state
- `tikra/api/` - ACME routes and JWS request dependencies
- `tikra/core/` - configuration, security, CSR validation, and ACME errors
- `tikra/db/` - SQLAlchemy models and async SQLite helpers
- `tikra/services/` - challenge checks and CA providers
- `tests/` - pytest suite
- `example.env` - example environment configuration
- `Dockerfile`, `docker-compose.yml`, and `.dockerignore` - container build and run configuration
- `docker-entrypoint.sh` - startup configuration and data-directory checks

## Current limitations

- RouterOS signing is the default and requires an existing CA and a configured REST user. `DummyCAProvider` is restricted to debug mode.
- `TIKRA_MODE` is not implemented. Validation is controlled by `TIKRA_SKIP_VALIDATION`.
