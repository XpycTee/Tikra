---
title: Use MikroTik RouterOS ACME Client with Tikra
description: Request and renew RouterOS certificates through a Tikra ACME directory and troubleshoot DNS, challenge access, and CA trust.
---

# MikroTik RouterOS

**Client status:** Tested with Tikra by the maintainer. The HTTPS example below
has not been independently tested. RouterOS 7.23 or later is required for the
custom directory; see the [tested container setup](../install.md#mikrotik-container).

## Configure and issue

Set up the [common prerequisites](index.md#before-issuing), including a
hostname for the directory (not an IP literal), RouterOS trust for its HTTPS
certificate, and reachability from Tikra to the router's challenge listener.
Replace the names and use a domain allowed by Tikra:

```routeros
/certificate/add-acme name=tikra-server directory-url="https://acme.example.com/directory" domain-names=server.example.com
```

Inspect the certificate and RouterOS logs for completion. Assign the issued
certificate to the intended service using that service's settings, then check
the chain from a device that trusts the RouterOS signing CA. Keep the router
and Tikra reachable for renewal; monitor expiry and the RouterOS logs rather
than assuming a renewal succeeded.

If issuance fails, check DNS from both sides, firewall access to the challenge,
directory TLS trust, allowlisting and EAB requirements. Consult the
[MikroTik certificate reference](https://help.mikrotik.com/docs/spaces/ROS/pages/2555969/Certificates)
for the client and version-specific renewal behavior.
