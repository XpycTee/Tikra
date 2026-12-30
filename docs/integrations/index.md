---
title: ACME Client Integrations for Tikra
description: Choose an ACME client for Tikra and understand compatibility, challenge reachability, certificate trust, and renewal prerequisites.
---

# ACME client integrations

The maintainer has tested Tikra with [MikroTik RouterOS](routeros.md),
[Caddy](caddy.md), [acme.sh](acme-sh.md), [Proxmox VE](proxmox.md), and
[Posh-ACME](posh-acme.md). This is client-level compatibility, not a claim
that every example or version on these pages was tested. The examples are
illustrative and have not been independently run as part of this documentation.

[Certbot](certbot.md) and [lego](lego.md) are unverified with Tikra, as are
Traefik and win-acme. A custom directory URL alone does not guarantee
interoperability. Consult the [Traefik ACME reference](https://doc.traefik.io/traefik/https/acme/)
or [win-acme custom ACME server reference](https://www.win-acme.com/reference/settings) when evaluating them.

## Before issuing

Replace `acme.example.com` and `server.example.com` with names you control.
Configure `https://acme.example.com/directory` as the actual public directory
URL and ensure it matches Tikra's `TIKRA_BASE_URL`. The client must trust the
CA that signs the directory's HTTPS certificate. This is separate from trusting
the RouterOS issuing CA on devices consuming the resulting certificate.
See [configuration](../configuration.md) and [RouterOS CA setup](../routeros.md).

For `http-01`, Tikra must reach the requested hostname on port 80; for
`tls-alpn-01`, on port 443. For `dns-01`, Tikra's DNS resolver must see the
challenge TXT record; wildcards require DNS validation. The name must pass the
allowlist, and EAB credentials are required if configured. See the
[ACME flow](../acme.md). An invalid authorization requires a new order.

Plain `http://acme.example.com:8000/directory` is only suitable for an isolated
lab; it does not protect the directory connection. Keep client account keys,
DNS credentials and certificate private keys protected. Monitor renewal and
verify the deployed certificate, its chain and expiry from a trusting client.
