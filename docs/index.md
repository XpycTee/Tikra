---
title: Documentation for the Tikra ACME Server
description: Documentation for Tikra, a self-hosted ACME v2 server that signs certificates through a MikroTik RouterOS CA. Install, configure, and run it in your lab.
---

# Tikra

Tikra is a lightweight, self-hosted ACME v2 Registration Authority (RA) built
with FastAPI. It lets standard ACME clients such as certbot, acme.sh, lego, and
RouterOS's built-in `/certificate/add-acme` obtain certificates signed through
your own MikroTik RouterOS certificate authority. It implements the core ACME v2
flow for account registration, orders, authorizations, challenge validation, CSR
finalization, certificate download, and account key rollover.

## What you get

- A self-hosted ACME v2 server with `http-01`, `tls-alpn-01`, and `dns-01` validation
- Certificates signed by your existing MikroTik RouterOS CA
- Docker, Docker Compose, and native RouterOS container deployments
- External Account Binding, domain allowlisting, direct HTTPS, and structured logging

## Supported ACME clients

Tikra implements ACME v2 (RFC 8555) and works with standard clients that accept
a custom ACME directory URL. Configure the client with
`http://acme.service.lan:8000/directory` (or your HTTPS URL) and make sure the
client trusts the issuing RouterOS CA where it validates the certificate chain.

- **RouterOS** — built-in `/certificate/add-acme` with `directory-url`. Requires
  RouterOS 7.23 or later; see the [MikroTik container](install.md#mikrotik-container)
  guide for a tested configuration.
- **certbot** — `certbot certonly --server http://acme.service.lan:8000/directory ...`.
  Use a DNS plugin for wildcard certificates.
- **acme.sh** — `acme.sh --issue --server http://acme.service.lan:8000/directory ...`.
- **lego** — `lego --server http://acme.service.lan:8000/directory ... run`.

The ACME protocol does not replace PKI trust: certificates issued by Tikra are
only trusted by systems that trust your RouterOS signing CA. `http-01` and
`tls-alpn-01` also require the client's server to be reachable by Tikra on
port 80 or port 443, respectively.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img src="assets/architecture-light.svg" width="760" alt="Tikra architecture: an ACME client sends ACME v2 requests to Tikra, which validates challenges and signs certificates through the RouterOS CA">
</picture>

An ACME client (RouterOS, certbot, acme.sh, or lego) talks to Tikra's ACME v2
endpoints. Tikra validates the `http-01`, `tls-alpn-01`, or `dns-01` challenge and forwards the
validated CSR to RouterOS over REST for signing with the configured CA. The
client then downloads the issued certificate chain from Tikra.

## Next steps

- [Installation](install.md) — Docker, Docker Compose, and RouterOS container deployment
- [Configuration](configuration.md) — environment variables, direct HTTPS, EAB, and logging
- [RouterOS CA provider](routeros.md) — preparing RouterOS and the REST user
- [ACME flow](acme.md) — endpoints, health checks, and validation modes
- [FAQ](faq.md) — common questions and project stability
