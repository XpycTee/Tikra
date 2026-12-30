<h1 align="center">
  <picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/banners/readme-dark.svg"><img src="docs/assets/banners/readme-light.svg" alt="Tikra — self-hosted ACME server for MikroTik RouterOS CA"></picture>
</h1>
<p align="center"><a href="README.md">English</a> · <a href="README.es.md">Español</a> · <a href="README.pt-BR.md">Português (Brasil)</a> · <a href="README.ru.md">Русский</a></p>
<p align="center">
  <a href="https://github.com/XpycTee/Tikra/releases"><img alt="Latest release including prereleases" src="https://img.shields.io/github/v/release/XpycTee/Tikra?include_prereleases&style=flat-square"></a>
  <a href="https://github.com/XpycTee/Tikra/actions/workflows/tests.yml"><img alt="Tests" src="https://img.shields.io/github/actions/workflow/status/XpycTee/Tikra/tests.yml?branch=main&style=flat-square&label=tests"></a>
  <a href="https://github.com/XpycTee/Tikra/pkgs/container/tikra"><img alt="GHCR container" src="https://img.shields.io/badge/GHCR-xpyctee%2Ftikra-blue?style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-green?style=flat-square"></a>
</p>
<p align="center"><a href="https://xpyctee.github.io/Tikra/">Website</a> · <a href="https://xpyctee.github.io/Tikra/docs/">Documentation</a> · <a href="#quick-start">Quick start</a> · <a href="https://github.com/XpycTee/Tikra/releases">Releases</a></p>

**Turn your MikroTik RouterOS CA into an ACME server.** Tikra is a lightweight, self-hosted ACME v2 registration authority: it automates issuance by validating requests and sending CSRs to your existing RouterOS CA. ACME clients can renew certificates automatically. The CA private key stays on RouterOS.

**Tested with:** MikroTik RouterOS · Caddy · acme.sh · Proxmox VE · Posh-ACME

## Features

<table>
<tr><td><img src="docs/assets/icons/acme.svg" width="32" alt=""> <strong>ACME v2</strong><br>Automated certificate issuance with standard clients.</td><td><img src="docs/assets/icons/certificate.svg" width="32" alt=""> <strong>RouterOS CA</strong><br>Sign with your existing certificate authority.</td></tr>
<tr><td><img src="docs/assets/icons/validation.svg" width="32" alt=""> <strong>Validation</strong><br>HTTP-01, DNS-01 and TLS-ALPN-01 challenges.</td><td><img src="docs/assets/icons/access-control.svg" width="32" alt=""> <strong>Access control</strong><br>External Account Binding and domain allowlisting.</td></tr>
<tr><td><img src="docs/assets/icons/container.svg" width="32" alt=""> <strong>Containers</strong><br>Docker Compose or RouterOS container deployment.</td><td><img src="docs/assets/icons/https.svg" width="32" alt=""> <strong>HTTPS</strong><br>Optional direct HTTPS with manual or automatic certificates.</td></tr>
</table>

## Architecture

<picture><source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/assets/architecture-mobile-dark.svg"><source media="(max-width: 600px)" srcset="docs/assets/architecture-mobile-light.svg"><source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg"><img src="docs/assets/architecture-light.svg" alt="ACME clients connect to Tikra, which validates requests and asks RouterOS CA to sign certificates"></picture>

## Quick start

1. Install Docker Compose and prepare an existing CA and dedicated REST user using the [RouterOS CA setup](https://xpyctee.github.io/Tikra/docs/routeros/#preparing-routeros). For installation on the router itself, see the **[RouterOS container installation guide](https://xpyctee.github.io/Tikra/docs/install/#mikrotik-container)**.

2. From a repository checkout, copy the configuration:

```bash
cp example.env .env
```

3. **Before starting**, edit `.env`. Set `TIKRA_BASE_URL=http://acme.example.com:8000` and include `server.example.com` in `TIKRA_ALLOWED_DOMAINS`. Set `TIKRA_MIKROTIK_URL`, `TIKRA_MIKROTIK_USER`, `TIKRA_MIKROTIK_PASSWORD`, and `TIKRA_MIKROTIK_SIGNING_CA_NAME` for your CA. Replace example values and keep `.env` private.

If the RouterOS REST HTTPS certificate is signed by a private CA, place its public CA certificate (no private key) on the host as `./routeros-ca.pem`. In `docker-compose.yml`, add a read-only bind mount under `services.tikra.volumes` alongside the existing data volume:

```yaml
    volumes:
      - tikra-data:/data
      - ./routeros-ca.pem:/config/routeros-ca.pem:ro
```

Set `TIKRA_MIKROTIK_TLS_CA_FILE=/config/routeros-ca.pem` in `.env`; this is the path inside the container. Keep TLS verification enabled. See [private REST CA with Docker Compose](https://xpyctee.github.io/Tikra/docs/routeros/#private-rest-ca-with-docker-compose).

> [!WARNING]
> RouterOS is the default signing provider and requires a host, REST credentials and an existing CA. Restrict the dedicated REST user to Tikra's container or host IP with `address=CONTAINER_IP`; otherwise other hosts can reuse its credentials. See the [full setup guide](https://xpyctee.github.io/Tikra/docs/routeros/#preparing-routeros). Use verified HTTPS for RouterOS REST: HTTP exposes credentials and belongs only on a trusted test network. Never use the debug dummy CA in production.

4. Start Tikra:

```bash
docker compose up -d
docker compose logs -f tikra
```

5. For this HTTP lab, point `acme.example.com` to Tikra and `server.example.com` to the ACME client in DNS. Allow Tikra to reach the client on port 80 for HTTP-01. The directory is `http://acme.example.com:8000/directory`. Configure EAB credentials in the client if enabled, and install trust for the RouterOS CA on clients that use the certificates.

With acme.sh installed and port 80 free on the client (with permission to bind it), issue a certificate using standalone mode:

```bash
acme.sh --issue --standalone -d server.example.com --server http://acme.example.com:8000/directory
```

Alternatively, on RouterOS with its ACME client and HTTP-01 reachability configured:

```routeros
/certificate/add-acme name=tikra-test directory-url="http://acme.example.com:8000/directory" domain-names=server.example.com
```

For HTTPS, configure Tikra or a reverse proxy, DNS, a trusted TLS certificate and port 443, and set `TIKRA_BASE_URL=https://acme.example.com`; then use `https://acme.example.com/directory`. See [configuration](https://xpyctee.github.io/Tikra/docs/configuration/) and [ACME flow](https://xpyctee.github.io/Tikra/docs/acme/).

## Compatibility

- **Tested:** [MikroTik RouterOS](https://xpyctee.github.io/Tikra/docs/integrations/routeros/), [Caddy](https://xpyctee.github.io/Tikra/docs/integrations/caddy/), [acme.sh](https://xpyctee.github.io/Tikra/docs/integrations/acme-sh/), [Proxmox VE](https://xpyctee.github.io/Tikra/docs/integrations/proxmox/), [Posh-ACME](https://xpyctee.github.io/Tikra/docs/integrations/posh-acme/).
- **Unverified:** [Certbot](https://xpyctee.github.io/Tikra/docs/integrations/certbot/), [lego](https://xpyctee.github.io/Tikra/docs/integrations/lego/), Traefik, win-acme. Compatibility is not guaranteed.

## Documentation

- [Overview](https://xpyctee.github.io/Tikra/docs/) · [Installation](https://xpyctee.github.io/Tikra/docs/install/) · [Configuration](https://xpyctee.github.io/Tikra/docs/configuration/)
- [RouterOS CA](https://xpyctee.github.io/Tikra/docs/routeros/) · [ACME flow](https://xpyctee.github.io/Tikra/docs/acme/) · [Integrations](https://xpyctee.github.io/Tikra/docs/integrations/) · [FAQ](https://xpyctee.github.io/Tikra/docs/faq/)

## Development

Follow [CONTRIBUTING.md](CONTRIBUTING.md) to set up a virtual environment and `.env`, then run:

```bash
.venv/bin/python -m tikra
.venv/bin/python -m pytest -q
```

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

## Support

<details>
<summary>Support the project financially</summary>

- USDT (TON network): `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`
- USDT (TRC20 network): `TH6CTQm3Hzuz4mswgDm5Bu5BkScUmp7mjz`
- Gram: `UQCyONkweyRW7xsMdIIIXckyIgJZE4PGMw6l3vthfQ1O6VyD`

Thank you for your support.

</details>

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for the full text.
