---
title: "Tikra FAQ: Networks, Clients, and Trust"
description: Practical answers about Tikra networking, RouterOS, ACME clients, validation, trust, and operations.
---

# FAQ

### What is Tikra?

Tikra is a self-hosted ACME registration authority that validates requests and
uses your existing MikroTik RouterOS CA to sign certificates.

## Networks and trust

### Can Tikra run on an internal network?

Yes. Clients must reach Tikra's directory, Tikra must reach RouterOS REST, and
Tikra must be able to resolve and reach the challenge target or DNS records.
Internal DNS and private addresses can be used.

### Does Tikra require internet access?

Not necessarily. An internal deployment can operate without internet access if
clients, RouterOS, challenge targets, and DNS resolvers are reachable locally.
External DNS resolvers or DNS providers, public challenge targets, image pulls,
and updates may require internet access, depending on your setup.

### Does Tikra need a public IP address?

No. A public address is not required for an internal deployment. Internet-facing
clients need a reachable directory and appropriate firewall and TLS protection.
Challenge reachability is from Tikra, not from a public CA. See
[Validation modes](acme.md#validation-modes).

### Why is my certificate not trusted?

Install the RouterOS signing CA certificate in each relying system's trust store.
Including the CA in the issued chain does not make it trusted automatically. The
HTTPS certificate used to reach Tikra also needs to be trusted by the ACME client.

### How does private ACME differ from Let's Encrypt?

Tikra uses your RouterOS CA, which relying systems must explicitly trust.
Let's Encrypt is a publicly trusted CA with its own validation and issuance
policies. See [Private ACME and Let's Encrypt](acme.md#private-acme-and-lets-encrypt).

### Can I use Tikra alongside Let's Encrypt?

Yes. Configure each client or certificate separately with the intended ACME
directory. Tikra certificates need private CA trust; Let's Encrypt certificates
normally use public trust. Each client must renew through its issuing service.
Coordinate clients and certificate deployment so they do not overwrite each
other's files or challenge responses. RouterOS can also reject duplicate common
names: Tikra automatically revokes only conflicting Tikra-created certificates,
not certificates managed by RouterOS ACME or other clients. Such conflicts can
make issuance fail; see [RouterOS CA provider](routeros.md).

## RouterOS and clients

### Can I run Tikra directly on MikroTik RouterOS?

Yes, as a RouterOS container on a supported device. See the
[MikroTik container installation guide](install.md#mikrotik-container).

### What RouterOS version and CA do I need?

The RouterOS container deployment requires RouterOS 7.23 or later; the example
was tested on CHR arm64 with RouterOS 7.24.8. Tikra uses an existing RouterOS
signing CA with its private key available on the router. It does not create or
manage that CA. See [RouterOS CA setup](routeros.md#preparing-routeros).

### Does Tikra have access to the CA private key?

In normal operation, RouterOS keeps the CA private key and signs the CSR; Tikra
does not download the CA private key. However, the required REST user has
sensitive permissions, so protect and restrict those credentials. Do not treat
the normal workflow as a guarantee that the account cannot access key material.
See [RouterOS CA setup](routeros.md#preparing-routeros).

### Which ACME clients can I use?

The maintainer has tested MikroTik RouterOS, Caddy, acme.sh, Proxmox VE, and
Posh-ACME. Certbot, lego, Traefik, and win-acme are unverified. A client needs a
custom directory URL and support for your chosen challenge and EAB settings.
See [Supported ACME clients](index.md#supported-acme-clients).

### Can I use Certbot or lego?

Both are unverified with Tikra, though clients that support a custom ACME
directory may work. Check the [Certbot](integrations/certbot.md) and
[lego](integrations/lego.md) guides and test your chosen validation and EAB
settings before relying on them.

## Validation and access

### Which ports and DNS records does validation require?

Tikra connects to the requested server on TCP port 80 for HTTP-01 or port 443
for TLS-ALPN-01. DNS-01 needs a resolvable `_acme-challenge` TXT record.
Wildcards require DNS-01. See [Validation modes](acme.md#validation-modes).

### Can I skip challenge validation?

`TIKRA_SKIP_VALIDATION=true` disables proof of domain control. Use it only in
isolated or trusted environments. It requires EAB and still enforces the domain
allowlist; neither replaces challenge validation. Restrict network access and
protect EAB credentials.

### How do I enable EAB?

Set `TIKRA_EAB_ENABLED=true` for either a single key or a multi-profile YAML
file, and configure the client with the corresponding credentials. Skip-validation
also forces EAB. See [External Account Binding profiles](configuration.md#external-account-binding-profiles).

### How do I restrict requested domains?

Set `TIKRA_ALLOWED_DOMAINS` or an EAB profile allowlist. An empty global list
allows all DNS names. Wildcard patterns match one label, not the apex or deeper
subdomains. See [Configuration](configuration.md).

## Operations

### What happens if Tikra or RouterOS is down?

New issuance and renewal cannot complete while the necessary service is
unavailable. Existing certificates remain usable until expiry subject to the
relying system's trust and revocation policy. Monitor expiry and restore service
before renewal deadlines.

### How do I back up, restore, or upgrade?

Stop all Tikra writers before copying SQLite data and test restoration before an
upgrade. See [Backup, restore, and upgrades](install.md#backup-restore-and-upgrades).
