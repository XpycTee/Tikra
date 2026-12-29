# AGENTS.md

## Project Overview

Tikra is a lightweight ACME Registration Authority (RA) written in Python. It exposes ACME v2 HTTP endpoints for account registration, orders, authorizations, challenges, and certificate issuance.

Key technologies:

- Python with FastAPI and Uvicorn
- Async SQLAlchemy and aiosqlite with SQLite/WAL persistence
- JWS/JWK handling through `joserfc`
- DNS validation through `dnspython`
- X.509/CSR and certificate generation through `cryptography`
- pytest and pytest-asyncio for tests

The application signs certificates through `RouterOSCAProvider` by default, using an existing RouterOS CA. RouterOS URL, REST credentials, CA name, and optional TLS CA file are implemented settings. The in-memory `DummyCAProvider` is available only when `TIKRA_DEBUG=true`.

## Repository Layout

- `tikra/main.py`: application factory, lifespan setup, middleware, and dependency state.
- `tikra/server.py` and `tikra/__main__.py`: `python -m tikra` launcher, data-directory validation, multi-address socket binding, and Uvicorn server execution.
- `tikra/api/routes.py`: ACME endpoints and response serialization.
- `tikra/api/dependencies.py`: JWS request parsing and account authentication.
- `tikra/core/`: configuration, listener socket creation, CSR validation, security, and ACME exception handling.
- `tikra/db/`: SQLAlchemy models and async SQLite session helpers.
- `tikra/services/`: challenge validation and CA provider implementations.
- `tests/`: pytest suite; test modules correspond to source areas.
- `tests/security_smoke.py`: HTTP smoke checks for the isolated Docker security test stack.
- `docker-compose.security.yml`: isolated debug-mode Compose configuration for container smoke tests.
- `.spectral.yaml`: Spectral ruleset for linting the generated FastAPI OpenAPI document.
- `example.env`: copyable development configuration.
- `docs/`: Markdown documentation sources published with MkDocs Material to GitHub Pages, including `docs/security-testing.md` for automated/manual security checks and the release checklist. `README.md` is the repository entry point for overview, development, contributing, support, and license.

## Setup

The repository uses pip requirements and includes a local `.venv` on development machines.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements-dev.txt
cp example.env .env
```

Keep `.env` local. It is ignored by Git and may contain EAB HMAC secrets. `TIKRA_BASE_URL` is required. The default data directory is `/data`; for local development, set `TIKRA_DATA_DIR=./data` or another writable path.

Configuration is read at application startup from `core/config.py` and `.env`. The complete supported configuration is documented in `docs/configuration.md`.

## Development Workflow

Start the configured server:

```bash
.venv/bin/python -m tikra
```

`TIKRA_LISTEN_HOST` accepts a comma-separated list of IPv4/IPv6 literals and defaults to `0.0.0.0,::`, bound as separate IPv4 and IPv6-only sockets. For local development with auto-reload and a single address:

```bash
.venv/bin/uvicorn tikra.main:app --reload --host 127.0.0.1 --port 8000
```

The VS Code launch configuration provides the same command. Before changing configuration behavior, read `docs/configuration.md` and `tests/test_config.py` to confirm the supported settings and their validation rules.

## Testing

Run the complete suite:

```bash
.venv/bin/python -m pytest -q
```

Run one test module:

```bash
.venv/bin/python -m pytest -q tests/test_acme_flow.py
```

Run tests selected by name:

```bash
.venv/bin/python -m pytest -q tests/test_acme_flow.py -k "new_account"
```

pytest configuration is in `pytest.ini`:

- Tests are discovered under `tests/`.
- Async tests use the `asyncio_mode = auto` setting.
- Add or update tests in the corresponding `tests/test_*.py` module.
- Use `tmp_path` or an async SQLite fixture for filesystem/database state; avoid writes to the real `/data/tikra.db`.
- Preserve ACME JWS nonce, Replay-Nonce header, and RFC error-type behavior when changing endpoints.

The GitHub Actions workflow also runs `pip-audit`, Bandit, Gitleaks, Spectral against a generated OpenAPI document, and an isolated Docker HTTP smoke job. Verify the actual output rather than relying on a fixed test count.

For focused security testing and the pre-release checklist, follow `docs/security-testing.md`. Spectral checks the FastAPI OpenAPI document only; it does not cover the full ACME contract. Test `/directory`, JWS authentication, nonce handling, and ACME state behavior separately.

## Code Style

- Follow standard PEP 8 and keep imports ordered by standard library, third-party, then local modules.
- Use type hints for new functions and prefer SQLAlchemy 2.x `Mapped[...]` declarations for models.
- Keep FastAPI route logic in `tikra/api/routes.py`; keep reusable security and validation logic in `tikra/core/` or `tikra/services/`.
- Use async functions and `AsyncSession` for database work.
- Prefer descriptive snake_case names for functions and variables.
- Preserve UTC timezone-aware `datetime` values. Format ACME timestamps as UTC RFC-style strings.
- Keep ACME error responses consistent with `tikra/core/exceptions.py` rather than returning ad hoc HTTP errors.
- Do not add comments for straightforward code. Add a short comment only for non-obvious protocol or security behavior.

No formatter or linter is currently configured in the repository. Do not introduce a new formatting or linting tool without a separate project decision.

## Architecture and Behavior

- `create_app()` creates the engine, async session factory, nonce manager, exception handlers, middleware, and the configured CA provider. RouterOS is the default; debug mode selects the in-memory dummy provider.
- SQLite database files are stored at `<TIKRA_DATA_DIR>/tikra.db`. Lifespan startup calls `init_db()` and disposes the engine on shutdown.
- SQLite is configured with WAL and foreign-key enforcement.
- Every response receives a fresh `Replay-Nonce` header and `Cache-Control: no-store` from middleware when a nonce header is absent.
- JWS verification expects the ACME protected URL to match the configured public base URL.
- New-account JWS messages use `jwk`; subsequent account JWS messages use `kid`.
- Replay nonce values are consumed and must not be reusable.
- Domain identifiers support DNS names and wildcard patterns from `TIKRA_ALLOWED_DOMAINS`.
- With `TIKRA_SKIP_VALIDATION=true`, authorizations and orders become ready immediately. This mode forces EAB and remains subject to domain allowlisting.
- Direct HTTPS is optional (`TIKRA_HTTPS_ENABLED`, default false). When enabled, `tikra/server.py` runs HTTP and HTTPS listeners in one event loop. `TIKRA_HTTPS_CERT_MODE=manual` validates supplied PEM cert/key files; `auto` issues and renews a certificate for the `TIKRA_BASE_URL` hostname through the RouterOS CA provider under `<TIKRA_DATA_DIR>/https/` when one third of the certificate lifetime remains.

## Build and Deployment

Run Tikra through the configured launcher:

```bash
.venv/bin/python -m tikra
```

The launcher prefers the `TIKRA_LISTEN_HOST` and `TIKRA_LISTEN_PORT` settings and supports multiple IPv4/IPv6 addresses. The plain Uvicorn CLI remains usable for single-address development or debugging.

## Security

- Never commit `.env`, EAB private/HMAC material, account keys, certificates, or database files.
- Run active security tests only against an authorized, isolated staging/test instance. Do not use production CA credentials, customer accounts, or production secrets in CI or test artifacts.
- Treat scanner output as a lead until confirmed manually. Redact credentials, JWS material, private keys, and personal data from logs and reports.
- Do not run destructive scans, unrestricted fuzzing, password attacks, or DoS/load tests against production. Agree on scope, rate, window, and stop conditions before active tests against shared staging.
- Block release on failing security regression tests or confirmed unresolved critical/high findings. Document accepted medium/low findings with an owner, rationale, and target date; follow `docs/security-testing.md` for the release checklist.
- Keep `TIKRA_SKIP_VALIDATION=false` outside trusted testing unless EAB is intentional and credentials are configured.
- Configure `TIKRA_ALLOWED_DOMAINS` for deployments that should restrict requested DNS names.
- Validate EAB HMAC keys and JWS signatures rather than weakening ACME verification for local testing.
- Use test keys and `DummyCAProvider` only in debug mode. RouterOS is the default CA provider; its URL, dedicated REST credentials, and existing CA must be configured. Do not represent dummy certificates as production certificates.

## Change Guidelines

- Add focused tests for behavior changes, especially ACME status transitions, JWS/EAB validation, domain allowlisting, challenge checks, persistence, and X.509/CSR handling.
- For ACME endpoint changes, check the directory metadata and public base URL behavior as well as the endpoint response.
- For security-sensitive changes, add or update focused pytest regressions and complete the relevant manual staging checks in `docs/security-testing.md` before release.
- Run the full pytest suite after changes to shared models, middleware, configuration, dependencies, or route serialization.
- Update `docs/` and `example.env` when adding or changing public environment variables.
- Preserve RouterOS as the default CA provider and keep `DummyCAProvider` restricted to debug mode. Change or expand CA-provider behavior only when the request explicitly covers it.
