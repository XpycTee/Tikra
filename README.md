# Tikra — Self-Hosted ACME Server for MikroTik RouterOS

[![Tests](https://img.shields.io/github/actions/workflow/status/XpycTee/Tikra/tests.yml?branch=main&style=for-the-badge&label=tests)](https://github.com/XpycTee/Tikra/actions/workflows/tests.yml)
[![Container](https://img.shields.io/badge/ghcr.io-xpyctee%2Ftikra-blue?style=for-the-badge)](https://github.com/XpycTee/Tikra/pkgs/container/tikra)
[![License: MIT](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)](LICENSE)
[![Status: beta](https://img.shields.io/badge/status-beta-orange?style=for-the-badge)](https://github.com/XpycTee/Tikra/releases)

**Website & docs:** https://xpyctee.github.io/Tikra/ · **Documentation:** https://xpyctee.github.io/Tikra/docs/ · **Releases:** https://github.com/XpycTee/Tikra/releases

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
settings, and `TIKRA_ALLOWED_DOMAINS`. See the
[installation guide](https://xpyctee.github.io/Tikra/docs/install/) for a
standalone `docker run` example and for running Tikra on RouterOS itself.

> [!WARNING]
> Tikra signs certificates through the configured RouterOS CA by default, so you
> must configure the RouterOS host, REST credentials, and an existing signing CA.
> Restrict the dedicated RouterOS user (for example `acme-bot`) to the IP address
> of the Tikra container or host: `/user/add acme-bot address=CONTAINER_IP`.
> Without that restriction, any other host can reuse the stored credentials.

## Documentation

The full documentation lives in [`docs/`](docs/) and is published at
https://xpyctee.github.io/Tikra/docs/.

- [Overview and architecture](https://xpyctee.github.io/Tikra/docs/) — what Tikra is, supported ACME clients, and architecture
- [Installation](https://xpyctee.github.io/Tikra/docs/install/) — Docker, Docker Compose, and MikroTik container
- [Configuration](https://xpyctee.github.io/Tikra/docs/configuration/) — environment variables, direct HTTPS, EAB, and logging
- [RouterOS CA provider](https://xpyctee.github.io/Tikra/docs/routeros/) — preparing RouterOS and the REST user
- [ACME flow](https://xpyctee.github.io/Tikra/docs/acme/) — endpoints, health checks, and validation modes
- [FAQ](https://xpyctee.github.io/Tikra/docs/faq/) — common questions and stability
- [Development](https://xpyctee.github.io/Tikra/docs/development/) — tests, project layout, and contributing
