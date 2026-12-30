---
title: ACME v2 Flow, Endpoints, and Validation
description: "Learn how Tikra handles the ACME v2 flow: endpoints, orders, http-01, tls-alpn-01 and dns-01 validation, health checks, and certificate issuance for standard clients."
---

# ACME flow

Tikra implements this flow:

1. `GET /directory` describes the nonce, account, order, revocation, and `key-change` endpoints, plus directory metadata.
2. `HEAD` or `GET /new-nonce` issues a fresh Replay-Nonce.
3. `POST /new-acct` creates or retrieves an account.
4. `POST /key-change` rolls over the account key.
5. `POST /new-order` creates a pending order and authorization challenges.
6. `POST /challenge/{public_id}` performs `http-01`, `tls-alpn-01`, or `dns-01` validation.
7. `POST /order/{public_id}/finalize` validates the CSR and requests certificate issuance.
8. `POST /cert/{public_id}` downloads the PEM certificate chain.
9. `POST /revoke-cert` revokes a certificate issued by Tikra.

Public resource URLs use an opaque 32-character hexadecimal `public_id`
(UUID4 without hyphens) for accounts, orders, authorizations, and challenges.
Internal integer IDs are not accepted in URLs. Tikra migrates existing
databases on startup and assigns `public_id` values.

ACME POST operations use JWS. New-account requests carry a `jwk`, and most later
requests carry an account `kid`. Revocation accepts either the issuing
account's `kid` or a `jwk` matching the certificate's public key. The payload
contains the base64url-encoded DER certificate and may include a revocation
`reason` from RFC 5280.

Use flattened JWS JSON with `protected`, `payload`, and `signature`. Sign the
exact configured public URL without a query string. Account and certificate keys
must be public EC or RSA JWKs. Tikra accepts ES256/384/512 and RS256/384/512.
HS256 is reserved for the nested external account binding. Account registration
requires a JSON object; `contact`, when present, is an array of ASCII `mailto:`
URIs, each with a single plain mailbox and no URI headers. An empty list is valid.

For POST-as-GET, sign zero bytes (`"payload": ""`). Sending `{}` to an order,
authorization or certificate URL returns `malformed`. On a challenge URL, a
zero-byte payload reads the challenge and `{}` starts validation. Repeating a
valid challenge returns its result. A failed validation makes the authorization
and order `invalid`. Create a new order to try again, even with a different
challenge type.

## Private ACME and Let's Encrypt

Tikra provides a private ACME registration authority backed by your RouterOS CA;
Let's Encrypt is a public certificate authority. Both use ACME, but Tikra-issued
certificates are not publicly trusted by default. You must distribute trust in
your CA to relying systems, maintain the CA and its key, and operate Tikra and
RouterOS. Tikra performs validation from its own network, so private DNS names
and addresses can work; public CA validation and issuance policies differ.
Choose based on where certificates need to be trusted and who operates the PKI.

## Identifiers and certificates

Send DNS names as ASCII, using IDNA A-labels for internationalized names.
Tikra allows a single leading `*.` wildcard. It rejects IP literals, numeric
addresses, whitespace, a trailing dot, invalid labels, labels over 63 octets,
and names over 253 octets. Tikra lowercases names, drops unknown identifier
fields, and keeps the first occurrence of each distinct name. The apex and
its wildcard are distinct identifiers.

The CSR must include a DNS-only subjectAltName extension matching the complete
order. A common name is optional and must match one of those DNS names. Tikra
returns `badCSR` before signing for missing or unauthorized names, CA privileges,
or extensions outside the TLS leaf policy. The supported extensions are SAN,
non-CA basic constraints, TLS key usage, server/client authentication EKU, and
TLS Feature. Tikra checks the signed leaf again before accepting it.

The directory always includes `meta.externalAccountRequired` with the value
matching the EAB configuration. The `/key-change` endpoint implements RFC 8555
Section 7.3.5: the client signs the outer JWS with the current account key and
the inner JWS with the new key. The request must match the account URL
and current account key. On success, the account ID, orders, and authorizations
remain intact, and the old account key can no longer authenticate requests. If
the new key already belongs to another account, Tikra returns `409 Conflict`
with that account's URL in the `Location` header.

A successful key rollover returns an empty `200` response. A successful
revocation also returns an empty `200` response. A repeated or concurrent
revocation returns `alreadyRevoked`. Only the request holding the database
reservation calls the CA. A CA error releases that reservation for retry.
Tikra treats the revocation reason as an advisory hint.
RouterOS's `issued-revoke` operation does not accept a reason value.

After signing, Tikra matches the new RouterOS certificate to the order's CSR.
It sets the certificate name to `tikra-{public_id[:12]}-{first_domain}`, using
the first 12 hexadecimal characters of the order's public ID. To revoke a
certificate, Tikra finds the name prefix from the order that issued it. This
avoids ambiguity when multiple certificates have the same common name.

The order public ID is random, so the certificate name does not repeat after
you recreate Tikra's database. This also keeps new orders from colliding with
old RouterOS certificate names. Legacy numeric Tikra certificate names are still
recognized as Tikra-owned during conflict cleanup.

If RouterOS refuses to sign because a valid certificate with the same common
name already exists, Tikra revokes the conflicting Tikra
certificates and retries the signing request once. This lets renewal and
re-issuance work on the same domain without removing RouterOS certificate
entries manually. It still works after you recreate Tikra's state. Tikra marks
superseded orders it knows about as revoked, so their `/revoke-cert` requests
return `alreadyRevoked`. If the remaining conflict is with a certificate not
created by Tikra, Tikra returns `rejectedIdentifier`. CA record names and REST
diagnostics stay out of client responses.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/directory` | Directory resource |
| `HEAD`, `GET` | `/new-nonce` | Replay-Nonce |
| `POST` | `/new-acct` | Create or retrieve an account |
| `POST` | `/key-change` | Roll over the account key |
| `POST` | `/new-order` | Create an order |
| `POST` | `/order/{public_id}` | POST-as-GET order status |
| `POST` | `/authz/{public_id}` | POST-as-GET authorization |
| `POST` | `/challenge/{public_id}` | Start challenge validation |
| `POST` | `/order/{public_id}/finalize` | Validate CSR and issue certificate |
| `POST` | `/cert/{public_id}` | Download certificate chain |
| `POST` | `/revoke-cert` | Revoke a certificate |
| `GET` | `/livez` | Process liveness check |
| `GET` | `/readyz` | Readiness check, including RouterOS connectivity |

## Health checks

`GET /livez` returns `200 OK` with `application/json` when the process is
running:

```json
{"status": "ok"}
```

`GET /readyz` checks connectivity and authentication against RouterOS with
`GET /system/resource` and returns `application/health+json`. When RouterOS is
reachable, the response is `200 OK`:

```json
{
  "status": "pass",
  "checks": {
    "mikrotik": {"status": "pass"}
  }
}
```

When the check fails, the response is `503 Service Unavailable`:

```json
{
  "status": "fail",
  "checks": {
    "mikrotik": {"status": "fail", "output": "connection refused"}
  }
}
```

In debug mode with the dummy CA provider, the `mikrotik` check always passes.
Both endpoints send `Cache-Control: no-store`. Like all responses, they also
include a `Replay-Nonce` header and an `X-Request-ID` header.

## Validation modes

### Standard validation

With `TIKRA_SKIP_VALIDATION=false`, each non-wildcard authorization contains `http-01`, `tls-alpn-01`, and `dns-01` challenges. Wildcard authorizations contain only `dns-01`.

The HTTP validator connects from Tikra to the requested domain on port 80 and requires:

```text
http://<domain>/.well-known/acme-challenge/<token>
```

to return the exact account key authorization.

The TLS-ALPN-01 validator connects to `<domain>:443` with SNI set to the domain and the ALPN protocol `acme-tls/1`. The server certificate must contain a single `dNSName` subjectAltName equal to the domain and a critical `acmeIdentifier` extension (`1.3.6.1.5.5.7.1.31`) holding the DER-encoded OCTET STRING of the SHA-256 account key authorization digest, as defined in RFC 8737. The certificate chain and its validity period are not used for this challenge. Tikra itself must be able to reach port 443 on the domain. The ACME client or TLS terminator must explicitly support `tls-alpn-01` and serve the challenge certificate for this SNI and ALPN value.

The DNS validator computes the RFC 8555 key authorization digest and checks a TXT record at:

```text
_acme-challenge.<domain>
```

### Skip-validation mode

With `TIKRA_SKIP_VALIDATION=true`, Tikra marks newly created authorizations and orders ready immediately. Tikra requires EAB credentials or an EAB YAML profile and still enforces the domain allowlist.

Use this mode only in isolated or trusted environments.
