---
title: "Tikra Configuration: Environment Variables and EAB"
description: Configure Tikra environment variables, direct HTTPS, External Account Binding profiles, domain allowlists, and structured logging for production deployments.
---

# Configuration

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
| `TIKRA_RATE_LIMIT_WINDOW_SECONDS` | `60` | Fixed rate-limit window size in seconds |
| `TIKRA_RATE_LIMIT_IP_GLOBAL` | `120` | Maximum ACME JWS requests per IP in each window |
| `TIKRA_RATE_LIMIT_ACCOUNT_GLOBAL` | `120` | Maximum authenticated ACME requests per account in each window |
| `TIKRA_RATE_LIMIT_IP_MUTATING` | `10` | Per-IP limit for account/order creation, key change, and finalize requests |
| `TIKRA_RATE_LIMIT_ACCOUNT_MUTATING` | `10` | Per-account limit for order creation, key change, and finalize requests |
| `TIKRA_RATE_LIMIT_IP_SENSITIVE` | `30` | Per-IP limit for challenge and revocation requests |
| `TIKRA_RATE_LIMIT_ACCOUNT_SENSITIVE` | `30` | Per-account limit for challenge and account-key revocation requests |
| `TIKRA_DATA_DIR` | `/data` | Writable directory that contains `tikra.db` |
| `TIKRA_ALLOWED_DOMAINS` | Empty | Comma-separated DNS names or `*.` wildcard patterns. A `*.example.test` pattern matches exactly one subdomain label (`www.example.test`) and the wildcard identifier `*.example.test`, not the apex or deeper subdomains. When empty, Tikra allows all DNS names |
| `TIKRA_DNS_RESOLVERS` | Empty | Comma-separated IPv4 or IPv6 DNS resolver addresses. When empty, Tikra uses the system resolvers |
| `TIKRA_CERTIFICATE_VALIDITY_DAYS` | `90` | Default validity period in days for issued certificates. An EAB profile can override it. RouterOS may limit it to the signing CA's remaining validity |
| `TIKRA_SKIP_VALIDATION` | `false` | Marks authorizations ready immediately and disables challenge checks |
| `TIKRA_EAB_ENABLED` | `false` | Requires External Account Binding for new accounts. EAB is always required when skip-validation is true. An existing EAB YAML file takes priority over `TIKRA_EAB_KID` / `TIKRA_EAB_HMAC_KEY` |
| `TIKRA_EAB_CONFIG_PATH` | `/config/eab.yml` | Optional multi-profile EAB YAML path. The file is required when the path is explicitly configured. Tikra detects file replacement, modification time and size changes. See [External Account Binding profiles](#external-account-binding-profiles) |
| `TIKRA_EAB_KID` | Unset | Simple single-key EAB key identifier. Required when EAB or skip-validation is active and no EAB YAML file is present. Ignored when the YAML file exists |
| `TIKRA_EAB_HMAC_KEY` | Unset | Simple single-key EAB HMAC key, base64url-encoded. Must decode to at least 32 bytes. Required when EAB or skip-validation is active and no EAB YAML file is present. Ignored when the YAML file exists |
| `TIKRA_DEBUG` | `false` | Selects the in-memory test CA instead of RouterOS |
| `TIKRA_DOCS_ENABLED` | `false` | Publishes Swagger UI (`/docs`), ReDoc (`/redoc`) and `/openapi.json` without authentication. Disabled by default even in debug mode. The UIs load external assets from jsDelivr, FastAPI and Google Fonts |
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

The Docker health check requests `/livez` on `TIKRA_LISTEN_PORT`. It tries the
configured addresses in order, using `127.0.0.1` for `0.0.0.0` and `::1` for
`::`. A single HTTP 200 response passes the check. The image entrypoint sets
`umask 077` for new files. Review existing volume permissions on upgrade and
restrict the data directory and backups to the service account.

When Tikra is behind a reverse proxy, set `TIKRA_PROXY_TRUSTED_HOSTS` to the
proxy's source IP address or network (for example, `172.20.0.0/16` for a
dedicated Docker network). Tikra then uses the proxy's `X-Forwarded-For` and
`X-Forwarded-Proto` headers, so `request.client.host` reflects the original
client. Do not trust all addresses. Configure only networks from which your
reverse proxy connects.

ACME JWS requests use fixed-window rate limits stored in SQLite, shared by
workers using the same database. All JWS requests have per-IP and (after account
authentication) per-account limits. Account/order creation, key changes, and
finalization also have the stricter `mutating` limits; challenges and
revocations use the `sensitive` limits. A request consumes each applicable
bucket once. Account limits apply after signature verification. Exceeding any limit returns ACME
`rateLimited` (HTTP 429) with `Retry-After`. Every setting must be a positive
integer. The global limits include normal polling, so raise them if a legitimate
ACME client workload needs more requests. IP limits use the client address
resolved by the trusted-proxy configuration above.

In production behind a reverse proxy, set `TIKRA_BASE_URL` to the public
`https://` URL, even if the proxy connects to Tikra over HTTP. Do not expose an
HTTP listener for the ACME hostname. If the proxy must accept HTTP on that
hostname, return `403` or `404` rather than redirecting to HTTPS.

## Direct HTTPS without a reverse proxy

For a single-instance setup without a reverse proxy, set
`TIKRA_HTTPS_ENABLED=true`. Tikra then opens an HTTPS listener on
`TIKRA_HTTPS_PORT` (default `8443`) in addition to the HTTP listener on
`TIKRA_LISTEN_PORT`. Set `TIKRA_BASE_URL` to the public HTTPS URL, for example:

```env
TIKRA_BASE_URL=https://acme.example.com:8443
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

If RouterOS reports a duplicate common name, Tikra applies the
[certificate conflict policy](routeros.md). Automatic CSRs omit the common
name for hostnames longer than 64 characters. Direct HTTPS uses ECDHE with
AES-GCM or ChaCha20 for TLS 1.2 and the platform defaults for TLS 1.3.

The HTTP listener remains available alongside HTTPS. You decide whether to
publish only the HTTPS port or block the HTTP port at the firewall. Tikra does
not redirect HTTP requests to HTTPS.

!!! important
    When `TIKRA_SKIP_VALIDATION=true`, Tikra automatically requires EAB and keeps domain allowlisting active. Use skip-validation mode only for trusted testing.

Keep `.env`, its backups and `config/eab.yml` out of source control and build
contexts. Restrict them to the service account (mode `0600`). Keep the proxy
backend on an internal network and publish only the required listener ports.

## External Account Binding profiles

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
invalid domain patterns are errors. Tikra checks the file inode, modification
time and size on `newAccount`, `newOrder`, and `finalize` requests. In Docker,
mount the containing directory so the service sees atomic file replacements.
File sharing can delay visibility. Confirm `auth.eab.config_reloaded` on every
instance before relying on profile removal. An invalid reload keeps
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
