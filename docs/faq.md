---
title: "FAQ: Trust, Wildcards, and RouterOS Support"
description: Answers about Tikra trust, wildcard certificates, RouterOS support, External Account Binding, and project stability for self-hosted ACME deployments.
---

# FAQ

## Is Tikra a replacement for Let's Encrypt?

No. Tikra is a self-hosted ACME Registration Authority, not a publicly trusted
certificate authority. It lets ACME clients obtain certificates signed by your
own MikroTik RouterOS CA. Those certificates are trusted only on systems that
trust that CA.

## Can I use certbot, acme.sh, or lego with Tikra?

Yes. Point the client at Tikra's `/directory` URL, for example
`http://acme.service.lan:8000/directory`. See
[Supported ACME clients](index.md#supported-acme-clients).

## Does Tikra support wildcard certificates?

Yes, with `dns-01` validation. Wildcard authorizations contain only the `dns-01`
challenge; see [Validation modes](acme.md#validation-modes).

## Which RouterOS versions are supported?

RouterOS 7.23 or later is required to run Tikra as a RouterOS container. The
container configuration is tested on RouterOS 7.24.8 CHR arm64.

## How do clients trust certificates issued by my RouterOS CA?

Import your RouterOS root CA certificate into the trust store of every system
that must trust the issued certificates. Issued certificate chains include the
RouterOS CA, but clients still need to trust that root.

## Does Tikra support External Account Binding?

Yes. Set `TIKRA_EAB_ENABLED=true` with `TIKRA_EAB_KID` and
`TIKRA_EAB_HMAC_KEY` for a single profile, or provide a multi-profile file at
`TIKRA_EAB_CONFIG_PATH` (default `/config/eab.yml`); see
[External Account Binding profiles](configuration.md#external-account-binding-profiles).

## Is Tikra production-ready?

Tikra is in beta (`v1.3.0-beta.2`). Test it in a lab, back up
`<TIKRA_DATA_DIR>/tikra.db`, and review
[SECURITY.md](https://github.com/XpycTee/Tikra/blob/main/SECURITY.md) before
exposing it to other systems. See [Stability](#stability).

## Stability

Tikra is currently in **beta** (`v1.3.0-beta.2`). Configuration and APIs may
change between beta releases; test upgrades in a lab and back up your database.
See [Releases](https://github.com/XpycTee/Tikra/releases) for changelogs.
