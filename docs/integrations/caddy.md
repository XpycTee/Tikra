---
title: Configure Caddy Automatic HTTPS with Tikra
description: Configure Caddy to obtain and renew a certificate from the Tikra ACME directory using a private RouterOS CA.
---

# Caddy

**Client status:** Tested with Tikra by the maintainer; this example has not
been independently tested. Complete the [common prerequisites](index.md#before-issuing).
Point `server.example.com` to Caddy and allow Tikra to reach its port 80 or 443.

## Configure and issue

Use a single explicit ACME issuer and direct its retry directory to Tikra too,
so retries do not use a public CA. This Caddyfile uses the system trust store
for the directory's HTTPS certificate:

```caddyfile
server.example.com {
    tls {
        issuer acme https://acme.example.com/directory {
            test_dir https://acme.example.com/directory
        }
    }
    respond "Tikra certificate configured"
}
```

Load the configuration using your normal Caddy service procedure. Caddy obtains
and renews the certificate automatically while running; persist its storage
across restarts and monitor logs and certificate expiry. If the directory uses
a private HTTPS root, install it in Caddy's system trust store or use the
issuer's `trusted_roots` setting. Separately distribute the RouterOS signing
CA to users of the site. For DNS validation and wildcards, use an appropriate
Caddy DNS provider module.

For failures, inspect Caddy logs, verify directory trust and that Tikra can
reach the chosen challenge port, then check allowlist and EAB settings. For
EAB, use the issuer configuration described in the
[Caddy TLS reference](https://caddyserver.com/docs/caddyfile/directives/tls).
