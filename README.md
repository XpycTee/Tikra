# Tikra

Lightweight ACME Registration Authority (RA). The current app uses an in-memory test CA; RouterOS integration is planned.

**Tikra** acts as an ACME-compatible validation layer (RFC 8555) in front of your MikroTik router. It handles domain validation challenges (`http-01`, `dns-01`, or trusted `whitelist` mode with EAB) from standard ACME clients (such as `certbot` or `acme.sh`) and delegates CSR signing to your internal Certificate Authority on RouterOS via REST API.

## Features

- **Standard ACME v2 (RFC 8555)** interface compatible with Certbot, `acme.sh`, and other standard ACME clients
- **Dual validation modes**:
  - `standard` — full `http-01` and `dns-01` domain validation
  - `whitelist` — simplified auto-approval for trusted networks (enforced with EAB and domain allowlists)
- **CA provider interface** for signing CSRs (currently backed by an in-memory test CA)
- **Environment-based configuration** for ACME endpoints, validation, EAB, DNS, and persistent data

## Quick Start

Copy `example.env` to `.env` and set the public base URL:

```env
TIKRA_BASE_URL=https://home.lan
TIKRA_ALLOWED_DOMAINS=*.home.lan
```

Tikra reads `.env` at startup. See [Environment variables](#environment-variables) for all supported settings and their defaults.

## Environment variables

The application currently reads the following variables. Names are case-sensitive.

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `TIKRA_BASE_URL` | URL | Required | Public base URL of the ACME service. Tikra uses it to build ACME endpoint URLs and validate request URLs. Include the externally reachable scheme, host, and any URL path prefix. |
| `TIKRA_DATA_DIR` | Path | `/data` | Directory for persistent application data. Tikra stores its SQLite database at `<directory>/tikra.db` and creates the directory if needed. |
| `TIKRA_ALLOWED_DOMAINS` | Comma-separated list | Empty (allow all) | DNS names and wildcard patterns accepted in ACME orders. For example, `*.home.lan,test.local`. Matching is case-insensitive. Configure an allowlist for trusted deployments; an empty list does not restrict requested domains. |
| `TIKRA_DNS_RESOLVERS` | Comma-separated IP addresses | Empty (system defaults) | DNS nameservers used for `dns-01` checks. Each entry must be an IPv4 or IPv6 address. If unset, the system resolver configuration is used. |
| `TIKRA_SKIP_VALIDATION` | Boolean | `false` | Skips ACME challenge validation and marks authorizations ready immediately. When enabled, Tikra also requires External Account Binding (EAB), but it still checks `TIKRA_ALLOWED_DOMAINS`. Use only for trusted clients and configure a restrictive domain allowlist. |
| `TIKRA_EAB_ENABLED` | Boolean | `false` | Requires EAB for new ACME account registrations. This is enabled automatically when `TIKRA_SKIP_VALIDATION=true`. |
| `TIKRA_EAB_KID` | String | Unset | EAB key identifier. Required when EAB is enabled, including when validation is skipped. |
| `TIKRA_EAB_HMAC_KEY` | Base64url-encoded string | Unset | Secret HMAC key used to verify EAB. Required when EAB is enabled, including when validation is skipped. Treat it as a secret and do not commit real values. |

Boolean values should be written as `true` or `false`. List values are comma-separated; whitespace around entries and empty entries are ignored. Invalid DNS resolver IP addresses and missing EAB credentials when EAB is required cause startup configuration to fail.

### Example configuration

```env
TIKRA_BASE_URL=https://acme.home.lan
TIKRA_DATA_DIR=/data
TIKRA_ALLOWED_DOMAINS=*.home.lan
TIKRA_DNS_RESOLVERS=192.168.88.1,1.1.1.1
TIKRA_SKIP_VALIDATION=false
TIKRA_EAB_ENABLED=false
TIKRA_EAB_KID=
TIKRA_EAB_HMAC_KEY=
```

### Configuration not currently wired up

`TIKRA_MODE` is not read by the application; standard challenge validation is the default, and `TIKRA_SKIP_VALIDATION` controls the skip-validation behavior. The `TIKRA_MIKROTIK_URL`, `TIKRA_MIKROTIK_USER`, `TIKRA_MIKROTIK_PASSWORD`, and `TIKRA_MIKROTIK_CA_NAME` entries in `example.env` are placeholders and currently have no effect. The app uses a dummy in-memory CA provider; RouterOS integration is not yet connected.

## Status

Work in progress — initial repository setup and architecture preparation.
