---
title: lego ACME Client Setup for Tikra
description: Evaluate lego against Tikra using a custom ACME directory and HTTP validation, with renewal and trust guidance.
---

# lego

**Client status:** Unverified with Tikra. This example adapts the existing Tikra
overview and official lego syntax; it has not been tested for interoperability.
Install lego and complete the [common prerequisites](index.md#before-issuing).
Port 80 must be free and reachable by Tikra for standalone HTTP validation.

## Issue and renew

```bash
lego run --server https://acme.example.com/directory --email admin@example.com --domains server.example.com --http
```

Use your own contact address and follow account prompts. Configure EAB if
required using the options in your installed lego version. Protect and persist
lego's account and certificate files, deploy the certificate and key to your
service, and reload it after renewal. Schedule renewal using the command and
options documented for your installed version; keep the same directory, account,
domains and challenge configuration. Verify the served certificate and expiry.
Trust the RouterOS signing CA on relying clients independently of the
directory HTTPS CA.

If issuance fails, check the directory TLS trust, account settings, allowlist,
DNS and port 80 reachability. Wildcards need a DNS provider integration. See
lego's [HTTP challenge guide](https://go-acme.github.io/lego/obtain/http01) and
[CLI options](https://go-acme.github.io/lego/references/ref-flags). The example
uses the current v5 CLI; v4 uses a different argument order and renewal command.
