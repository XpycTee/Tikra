# Tikra: Self-Hosted ACME Server for MikroTik RouterOS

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

- A self-hosted ACME v2 server with `http-01`, `tls-alpn-01`, and `dns-01` validation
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
