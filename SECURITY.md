# Security Policy

Tikra is a self-hosted ACME Registration Authority that stores RouterOS REST
credentials and signs certificates with a RouterOS CA. Please report suspected
vulnerabilities privately.

## Reporting a Vulnerability

Use GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability**.
3. Describe the issue, affected version or commit, and reproduction steps.

Direct link:
https://github.com/XpycTee/Tikra/security/advisories/new

Do not open a public issue for security problems. Do not include real RouterOS
passwords, EAB secrets, account keys, private certificates, or production
database files in the report. Use redacted examples.

Useful reports include:

- authentication or JWS/EAB verification bypasses
- replay-nonce reuse or request URL verification bypasses
- domain allowlist or challenge validation bypasses
- credential or secret leakage in logs or error responses
- unsafe defaults that expose the RouterOS REST credentials or signing CA

## Supported Versions

The project is in beta. Security fixes target the latest published release and
the `main` branch. Check [Releases](https://github.com/XpycTee/Tikra/releases)
for the current version.

## Hardening Notes

- Restrict the RouterOS REST user to the Tikra host or container address.
- Use HTTPS for RouterOS REST when the network is not fully trusted.
- Keep `.env`, EAB keys, account keys, and database files out of source control.
- Set `TIKRA_ALLOWED_DOMAINS` to restrict which DNS names can be requested.
- Use `TIKRA_SKIP_VALIDATION=true` only in isolated or trusted test environments.
