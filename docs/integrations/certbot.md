---
title: Certbot Custom ACME Directory for Tikra
description: Evaluate Certbot standalone issuance and renewal against a Tikra custom ACME directory, with interoperability caveats.
---

# Certbot

**Client status:** Unverified with Tikra. This example is based on the existing
Tikra overview and official Certbot syntax, not an interoperability test.
Complete the [common prerequisites](index.md#before-issuing), install Certbot,
and make port 80 available and reachable by Tikra for HTTP validation.

## Issue and renew

```bash
certbot certonly --standalone --server https://acme.example.com/directory -d server.example.com
```

Follow the account prompts. If Tikra requires EAB, consult Certbot's account
options before proceeding. Configure your service to use Certbot's managed
certificate and key paths, restrict private key access, and arrange a deploy
hook to reload the service on renewal. Certbot's scheduled renewal uses saved
configuration; ensure the standalone port is available then. Check renewal logs
and the served certificate's expiry and chain. Trust the RouterOS signing CA on
relying clients, separate from directory HTTPS trust.

For errors, inspect Certbot logs, directory trust, domain allowlisting and
Tikra-to-client port 80 reachability. Wildcards require a DNS plugin. See the
[official Certbot user guide](https://eff-certbot.readthedocs.io/en/stable/using.html).
