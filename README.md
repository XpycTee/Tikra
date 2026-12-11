# Tikra

Lightweight ACME Registration Authority (RA) backed by MikroTik RouterOS CA.

**Tikra** acts as an ACME-compatible validation layer (RFC 8555) in front of your MikroTik router. It handles domain validation challenges (`http-01`, `dns-01`, or trusted `whitelist` mode with EAB) from standard ACME clients (such as `certbot` or `acme.sh`) and delegates CSR signing to your internal Certificate Authority on RouterOS via REST API.

## Features

- **Standard ACME v2 (RFC 8555)** interface compatible with Certbot, `acme.sh`, and other standard ACME clients
- **Dual validation modes**:
  - `standard` — full `http-01` and `dns-01` domain validation
  - `whitelist` — simplified auto-approval for trusted networks (enforced with EAB and domain allowlists)
- **MikroTik RouterOS REST API** integration for signing CSRs with your own root CA
- **Zero-config Docker setup** driven entirely by environment variables

## Quick Start (Environment Variables)

Copy `example.env` to `.env` and adjust the minimal required settings:

```env
TIKRA_BASE_URL=https://home.lan
TIKRA_MODE=standard
TIKRA_ALLOWED_DOMAINS=*.home.lan

TIKRA_MIKROTIK_URL=https://192.168.88.1
TIKRA_MIKROTIK_USER=acme-bot
TIKRA_MIKROTIK_PASSWORD=your_password
TIKRA_MIKROTIK_CA_NAME=MyRootCA
```

## Status

Work in progress — initial repository setup and architecture preparation.
