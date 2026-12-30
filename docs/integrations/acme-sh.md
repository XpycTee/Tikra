---
title: Issue Certificates with acme.sh and Tikra
description: Use acme.sh standalone HTTP validation with a Tikra directory and manage installation, renewal, and trust.
---

# acme.sh

**Client status:** Tested with Tikra by the maintainer; the example below has
not been independently tested. Install acme.sh and complete the
[common prerequisites](index.md#before-issuing). The standalone listener needs
port 80 free and reachable by Tikra for the requested hostname.

## Issue and deploy

```bash
acme.sh --issue --standalone -d server.example.com --server https://acme.example.com/directory
```

Install the certificate and key to your service's paths using acme.sh's
`--install-cert` workflow and a service-specific reload command. Do not serve
files directly from its internal working directory. Protect private keys and
preserve the acme.sh account and configuration directory. Its scheduled renewal
must run with port 80 available and must reload the service after changes.
Distribute the RouterOS signing CA to relying clients; trust the directory's
HTTPS CA on the acme.sh host separately.

If registration or issuance fails, check directory trust, DNS, port 80, EAB and
Tikra's allowlist. Wildcards require a DNS API integration and `dns-01`; select
the plugin and protect its credentials. See the official
[issuance guide](https://github.com/acmesh-official/acme.sh/wiki/How-to-issue-a-cert)
and [project documentation](https://github.com/acmesh-official/acme.sh).
