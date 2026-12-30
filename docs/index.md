---
title: Documentation for the Tikra ACME Server
description: Documentation for Tikra, a self-hosted ACME v2 server that signs certificates through a MikroTik RouterOS CA. Install, configure, and run it in your lab.
---

# Tikra

Tikra is a lightweight, self-hosted ACME v2 Registration Authority (RA) built
with FastAPI. It lets ACME clients configured with a custom directory URL obtain
certificates signed through
your own MikroTik RouterOS certificate authority. It implements the core ACME v2
flow for account registration, orders, authorizations, challenge validation, CSR
finalization, certificate download, and account key rollover.

## What you get

- A self-hosted ACME v2 server with `http-01`, `tls-alpn-01`, and `dns-01` validation
- Certificates signed by your existing MikroTik RouterOS CA
- Docker, Docker Compose, and native RouterOS container deployments
- External Account Binding, domain allowlisting, direct HTTPS, and structured logging

## Supported ACME clients

Tikra implements ACME v2 (RFC 8555). Configure a client to use your directory,
for example `https://acme.example.com/directory`, and check that it supports the
challenge and EAB settings you choose.

**Tested by the maintainer:** MikroTik RouterOS, Caddy, acme.sh, Proxmox VE,
and Posh-ACME. **Unverified:** Certbot, lego, Traefik, and win-acme. An
unverified client may work, but its integration has not been confirmed. See
[Client integrations](integrations/index.md) for setup and testing guidance.

Certificates are trusted only by systems that trust your RouterOS signing CA.
For challenge requirements, see [Validation modes](acme.md#validation-modes).

## Architecture

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="assets/architecture-mobile-dark.svg">
  <source media="(max-width: 600px)" srcset="assets/architecture-mobile-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/architecture-light.svg">
  <img src="assets/architecture-light.svg" width="760" alt="Tikra architecture: an ACME client sends ACME v2 requests to Tikra, which validates challenges and signs certificates through the RouterOS CA">
</picture>

An ACME client talks to Tikra's ACME v2
endpoints. Tikra validates the `http-01`, `tls-alpn-01`, or `dns-01` challenge and forwards the
validated CSR to RouterOS over REST for signing with the configured CA. The
client then downloads the issued certificate chain from Tikra.

## Next steps

- [Installation](install.md) — Docker, Docker Compose, and RouterOS container deployment
- [Configuration](configuration.md) — environment variables, direct HTTPS, EAB, and logging
- [RouterOS CA provider](routeros.md) — preparing RouterOS and the REST user
- [ACME flow](acme.md) — endpoints, health checks, and validation modes
- [FAQ](faq.md) — deployment and operation questions
