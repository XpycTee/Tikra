# Tikra

Tikra is a lightweight ACME Registration Authority (RA) built with FastAPI. It implements the core ACME v2 flow for account registration, orders, authorizations, challenge validation, CSR finalization, and certificate download.

> [!WARNING]
> Tikra currently issues certificates with an in-memory test CA. It is intended for development and testing, not as a production certificate authority.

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

Set at least a public base URL and a local data directory:

```env
TIKRA_BASE_URL=http://localhost:8000
TIKRA_DATA_DIR=./data
TIKRA_ALLOWED_DOMAINS=*.home.lan,test.local
TIKRA_SKIP_VALIDATION=false
```

Start the server:

```bash
.venv/bin/uvicorn tikra.main:app --reload --host 127.0.0.1 --port 8000
```

The directory is available at `http://localhost:8000/directory`.

## Configuration

Configuration is read from environment variables and `.env` at application startup.

| Variable | Default | Description |
| --- | --- | --- |
| `TIKRA_BASE_URL` | Required | Public scheme, host, and optional path prefix used in ACME URLs and JWS URL verification |
| `TIKRA_DATA_DIR` | `/data` | Directory containing `tikra.db` |
| `TIKRA_ALLOWED_DOMAINS` | Empty; allow all | Comma-separated DNS names or wildcard patterns |
| `TIKRA_DNS_RESOLVERS` | Empty; system resolvers | Comma-separated IPv4 or IPv6 DNS resolver addresses |
| `TIKRA_SKIP_VALIDATION` | `false` | Marks authorizations ready immediately and disables challenge checks |
| `TIKRA_EAB_ENABLED` | `false` | Requires External Account Binding for new accounts |
| `TIKRA_EAB_KID` | Unset | External Account Binding key identifier |
| `TIKRA_EAB_HMAC_KEY` | Unset | Base64url-encoded External Account Binding HMAC key |
| `TIKRA_DEBUG` | `false` | Selects the in-memory test CA instead of RouterOS |
| `TIKRA_CA_PROVIDER` | `routeros` | Certificate signer: `routeros` for an existing RouterOS CA; `dummy` is available only in debug mode |
| `TIKRA_MIKROTIK_URL` | Unset | RouterOS HTTPS host URL, optionally ending in `/rest` |
| `TIKRA_MIKROTIK_USER` | Unset | Dedicated RouterOS REST username |
| `TIKRA_MIKROTIK_PASSWORD` | Unset | Password for the RouterOS REST user |
| `TIKRA_MIKROTIK_CA_NAME` | Unset | Name of the CA already installed on RouterOS |
| `TIKRA_MIKROTIK_TLS_CA_FILE` | Unset | Optional CA certificate file used to verify RouterOS's HTTPS certificate; system trust is used when unset |

Boolean values use `true` or `false`. List values are comma-separated and ignore surrounding whitespace.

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

The RouterOS REST API must be reachable over HTTPS. Certificate verification is
always enabled: use a certificate trusted by the system or set
`TIKRA_MIKROTIK_TLS_CA_FILE` to the CA certificate that issued the RouterOS
HTTPS certificate. Do not expose the REST service to untrusted networks. Use a
dedicated RouterOS user with only the required `api`, `rest-api`, `write`,
`sensitive`, `ftp`, and `test` policies, and restrict access to the Tikra host.
RouterOS limits `/file` text contents to under 60 KiB and `/file/read` responses
to 32 KiB per request. RouterOS retains issued certificates in its certificate
store; Tikra removes the temporary CSR and exported files.

## ACME flow

The current endpoints implement the following flow:

1. `GET /directory` describes the nonce, account, and order endpoints.
2. `HEAD` or `GET /nonce` issues a fresh Replay-Nonce.
3. `POST /account` creates or retrieves an account.
4. `POST /order` creates a pending order and authorization challenges.
5. `POST /challenge/{challenge_id}` performs `http-01` or `dns-01` validation.
6. `POST /order/{order_id}/finalize` validates the CSR and requests certificate issuance.
7. `POST /cert/{order_id}` downloads the PEM certificate chain.

All account and order POST operations use JWS. New-account requests carry a `jwk`; later requests carry an account `kid`.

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

## Current limitations

- RouterOS signing is the default and requires an existing CA and a configured REST user. `DummyCAProvider` is restricted to debug mode.
- `Dockerfile` and `docker-compose.yml` are currently empty.
- `TIKRA_MODE` is not implemented. Validation is controlled by `TIKRA_SKIP_VALIDATION`.
