# Contributing to Tikra

Contributions are welcome. Open an issue to discuss a bug or feature, or submit
a pull request against `main`.

## Development Setup

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements-dev.txt
cp example.env .env
```

Keep `.env` local; it is ignored by Git and may contain EAB secrets. Set
`TIKRA_BASE_URL` and, for local work, `TIKRA_DATA_DIR=./data`. For the in-memory
test CA, set `TIKRA_DEBUG=true` and `TIKRA_CA_PROVIDER=dummy`. RouterOS is the
default CA provider; dummy certificates must not be used as production
certificates.

Start the server:

```bash
.venv/bin/python -m tikra
```

## Tests

Run the full suite before submitting a change:

```bash
.venv/bin/python -m pytest -q
```

Run a single module or filtered tests:

```bash
.venv/bin/python -m pytest -q tests/test_acme_flow.py
.venv/bin/python -m pytest -q tests/test_acme_flow.py -k "new_account"
```

Tests use temporary paths and databases. Do not run tests against
`/data/tikra.db`.

## Guidelines

- Follow PEP 8 and keep imports ordered: standard library, third-party, local.
- Add focused tests for behavior changes, especially ACME status transitions,
  JWS/EAB validation, domain allowlisting, challenge checks, persistence, and
  X.509/CSR handling.
- Keep ACME error responses consistent with `tikra/core/exceptions.py`.
- Preserve ACME JWS nonce, `Replay-Nonce`, and RFC error-type behavior.
- Update `docs/` and `example.env` when public environment variables change.
- Do not add a new formatter or linter without a separate project decision.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
Do not open a public issue for a security problem.

## Project layout

- `tikra/main.py`: application setup, lifespan, middleware, and dependency state.
- `tikra/api/`: ACME routes and JWS request dependencies.
- `tikra/core/`: configuration, security, CSR validation, and ACME errors.
- `tikra/db/`: SQLAlchemy models and async SQLite helpers.
- `tikra/services/`: challenge checks and CA providers.
- `tests/`: pytest suite; `example.env`: example configuration.
- `Dockerfile`, `docker-compose.yml`, `.dockerignore`, and `docker-entrypoint.sh`: container build and startup.

## README translations

Keep `README.ru.md`, `README.es.md`, and `README.pt-BR.md` aligned with
`README.md` when changing features, commands,
links, security guidance, or compatibility claims. English is authoritative if
translations differ. Preserve the financial support text verbatim in all versions.
