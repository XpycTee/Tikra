# Development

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
[CONTRIBUTING.md](https://github.com/XpycTee/Tikra/blob/main/CONTRIBUTING.md)
for the development workflow. Report security issues privately as described in
[SECURITY.md](https://github.com/XpycTee/Tikra/blob/main/SECURITY.md).

??? note "Support the project financially"
    - USDT (TON network): `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`
    - USDT (TRC20 network): `TH6CTQm3Hzuz4mswgDm5Bu5BkScUmp7mjz`
    - Gram: `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`

## License

This project is released under the MIT License. See
[LICENSE](https://github.com/XpycTee/Tikra/blob/main/LICENSE) for the full text.
