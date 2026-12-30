---
title: Posh-ACME Certificate Issuance with Tikra
description: Use Posh-ACME with Tikra and DNS validation, and plan secure deployment and renewal on Windows or PowerShell.
---

# Posh-ACME

**Client status:** Tested with Tikra by the maintainer; this manual DNS example
has not been independently tested. Install Posh-ACME, trust the directory HTTPS
CA on the host, and complete the [common prerequisites](index.md#before-issuing).

## Issue with manual DNS

Choose a strong, unique PFX password before issuing. Enter it at the prompt;
the example stops if the password is empty instead of using the module default.

```powershell
$pfxPassword = Read-Host 'PFX password' -AsSecureString
if (-not $pfxPassword -or $pfxPassword.Length -eq 0) {
    throw 'A non-empty PFX password is required.'
}
Set-PAServer -DirectoryUrl 'https://acme.example.com/directory'
New-PACertificate 'server.example.com' -DirectoryUrl 'https://acme.example.com/directory' -AcceptTOS -PfxPassSecure $pfxPassword
```

Follow the prompt to publish the TXT record and wait until Tikra's resolver can
see it. Review any applicable terms before accepting them. If EAB is required,
configure the account using the [EAB guide](https://poshac.me/docs/v4/Guides/External-Account-Binding/)
before ordering. Inspect the returned certificate paths and install and bind the
certificate to the intended service. Restrict access to the output directory,
private key and PFX, and store the password separately in a secure vault. The
password does not replace filesystem access controls.

Manual DNS needs human action on renewal. For automation, configure a suitable
DNS plugin, protect its credentials, schedule Posh-ACME renewal, and arrange
service deployment and reload. Trust the RouterOS signing CA on relying
clients. If issuance fails, check the selected directory, TLS trust, TXT
propagation, allowlist and account configuration. See
[New-PACertificate](https://poshac.me/docs/v4/Functions/New-PACertificate/) and
[Set-PAServer](https://poshac.me/docs/v4/Functions/Set-PAServer/).
