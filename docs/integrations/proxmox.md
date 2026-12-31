---
title: Proxmox VE ACME Certificates with Tikra
description: Configure a Proxmox VE ACME account and node certificate using Tikra, including validation, renewal, and trust checks.
---

# Proxmox VE

**Client status:** Tested with Tikra by the maintainer; these steps have not
been independently tested. Complete the [common prerequisites](index.md#before-issuing)
on each node, including HTTPS directory trust and challenge reachability.

## Register the ACME account in the node shell

By default, the Proxmox VE web interface only offers preset ACME directories.
To use Tikra's custom directory URL, run the following commands as `root` in
the node shell. Replace the email address and directory URL with your own.

This example assumes Tikra does not require External Account Binding (EAB).
If EAB is required, check whether your version of
[`pvenode`](https://pve.proxmox.com/pve-docs/pvenode.1.html) supports it
before registering.

```bash
pvenode acme account register tikra admin@example.com \
  --directory https://acme.example.com/directory
pvenode acme account info tikra
```

Check that the account details show Tikra's directory URL.

## Issue the node certificate in the web interface

Open **Node → System → Certificates → ACME**, select the `tikra` account
and add `server.example.com` as an ACME domain. Choose standalone HTTP
validation or a configured DNS plugin, then order the certificate. HTTP
validation requires Tikra to reach the node on port 80; DNS validation needs
an appropriate provider configuration and protected credentials.

Proxmox installs the ordered certificate for the node and attempts automatic
renewal; check the task log, expiry and the certificate presented by the web
interface. Preserve the account and plugin configuration and ensure challenge
access remains available. Trust the RouterOS signing CA in browsers separately
from the CA used to validate the directory endpoint.

If an order fails, check the selected account's directory, EAB, DNS, firewall,
allowlist and Proxmox task log. Changing an account's directory is unsupported;
create an account for the intended endpoint instead. See the official
[Proxmox certificate management guide](https://pve.proxmox.com/wiki/Certificate_Management).
