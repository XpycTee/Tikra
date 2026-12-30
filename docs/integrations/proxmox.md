---
title: Proxmox VE ACME Certificates with Tikra
description: Configure a Proxmox VE ACME account and node certificate using Tikra, including validation, renewal, and trust checks.
---

# Proxmox VE

**Client status:** Tested with Tikra by the maintainer; these steps have not
been independently tested. Complete the [common prerequisites](index.md#before-issuing)
on each node, including HTTPS directory trust and challenge reachability.

## Configure and issue

In the Proxmox web interface, create an ACME account under **Datacenter → ACME**
and choose the custom directory `https://acme.example.com/directory`. Configure
EAB if required. Under the node's **Certificates** panel, select that account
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
