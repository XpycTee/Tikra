---
title: RouterOS CA Setup for the ACME Server
description: "Prepare RouterOS for Tikra: create the signing CA, configure a restricted REST user, and connect Tikra to the RouterOS REST API with this setup guide."
---

# RouterOS CA provider

Tikra signs through an existing RouterOS CA by default. Set the RouterOS URL,
REST credentials, and the name of that CA. Tikra still runs the ACME flow and
sends each validated CSR to RouterOS for signing. Tikra does not create or
manage the RouterOS CA.

For local development, set `TIKRA_DEBUG=true` to select the in-memory
`DummyCAProvider`. This setting overrides `TIKRA_CA_PROVIDER`. At startup,
Tikra rejects `TIKRA_CA_PROVIDER=dummy` unless debug mode is on.

## Preparing RouterOS

Configure the following objects before starting Tikra with the RouterOS provider:

1. Create a CA certificate in the RouterOS certificate store, or use an existing
   CA that you control with its private key available on RouterOS. This certificate is the root/signing CA (for example, `Tikra-CA`). The CA name in
   `TIKRA_MIKROTIK_SIGNING_CA_NAME` must match the certificate exactly. Tikra
   does not create or replace the root CA.
2. Create a dedicated group or use an existing group with these policies:
   `rest-api`, `api`, `read`, `write`, `sensitive`, `ftp`, `policy`, and `test`.
   These policies cover the REST operations that Tikra uses. Tikra lists and
   exports certificates, signs and revokes certificates, and uploads, reads, and
   deletes temporary CSR and exported files. For example:

    ```routeros
    /user/group/add name=tikra policy=rest-api,api,read,write,sensitive,ftp,policy,test
    ```

3. Create a separate RouterOS user for Tikra in that group, and set `TIKRA_MIKROTIK_USER` and
   `TIKRA_MIKROTIK_PASSWORD`. Always restrict the user to the IP address of the
   Tikra container or host in the user's `address` field, so no other host can
   use the credentials. Replace `CONTAINER_IP` and `YOUR_STRONG_PASSWORD` below
   with the actual address and a unique strong password; do not use the
   placeholders literally. Enter and store credentials securely, and avoid
   exposing them in command history, logs, or shared configuration:

    !!! warning
        Without the `address=CONTAINER_IP` restriction, a leaked RouterOS user
        password grants full REST access to the CA from any network host.

    ```routeros
    /user/add name=acme-bot address=CONTAINER_IP password="YOUR_STRONG_PASSWORD" group=tikra
    ```

4. Enable the HTTPS REST API on a private address or dedicated management
   interface. Set `TIKRA_MIKROTIK_URL` to the `https://<host>` or
   `https://<host>/rest` URL. Restrict access to the Tikra host with RouterOS
   firewall rules. Tikra accepts a plain `http://` RouterOS URL and logs a
   startup warning. Use plain HTTP only on a trusted private or testing
   network, because REST credentials would travel unencrypted.
5. Install a trusted certificate for the RouterOS HTTPS service. Generate or
   import a server certificate for the RouterOS management hostname, or issue it
   with the root CA used by your private PKI. The certificate must match the
   hostname in `TIKRA_MIKROTIK_URL`. Tikra verifies the RouterOS HTTPS
   certificate by default.
6. Check whether the certificate for the RouterOS HTTPS service chains to a
   private CA that is not in the system trust store. If it does, set
   `TIKRA_MIKROTIK_TLS_CA_FILE` to a PEM file containing that CA certificate or
   its CA bundle.
   This file lets Tikra verify RouterOS's HTTPS identity. It is separate from
   `TIKRA_MIKROTIK_SIGNING_CA_NAME`, which selects the CA that RouterOS uses to
   sign ACME-validated CSRs. When the RouterOS HTTPS certificate chains to a CA
    that the system trusts, leave the file unset. Do not include credentials in
    `TIKRA_MIKROTIK_URL`. For Docker Compose, see
    [Private REST CA with Docker Compose](#private-rest-ca-with-docker-compose).

The TLS setup for RouterOS REST is separate from ACME challenge validation. The
ACME server and the configured domain infrastructure provide HTTP-01 and DNS-01
trust and reachability. The root CA stored on RouterOS does not affect those
checks.

## Private REST CA with Docker Compose

If the RouterOS HTTPS certificate is issued by a private CA, place its public
CA certificate or bundle in PEM format at `./routeros-ca.pem` next to the
Compose file before starting the container. The host path must already exist as
a readable file. Do not put a private key in this file. The RouterOS HTTPS
certificate must chain to that CA and cover `router.example.com`.

In the existing `docker-compose.yml`, add the read-only CA mount to the `tikra`
service's `volumes` list, retaining the persistent data volume:

```yaml
services:
  tikra:
    # Keep the existing image, env_file, environment, ports, and restart settings.
    volumes:
      - tikra-data:/data
      - ./routeros-ca.pem:/config/routeros-ca.pem:ro
```

Keep the existing top-level `volumes: tikra-data:` declaration. In the `.env`
file loaded by the Compose service, set the RouterOS URL and the **container**
path to the CA file:

```env
TIKRA_MIKROTIK_URL=https://router.example.com
TIKRA_MIKROTIK_TLS_CA_FILE=/config/routeros-ca.pem
TIKRA_MIKROTIK_TLS_VERIFY=true
```

Use your actual RouterOS hostname and ensure it resolves from the container.
TLS verification remains enabled; the CA file lets Tikra verify the certificate
chain and hostname. Configure the required RouterOS credentials and signing CA
name separately, and protect the `.env` file.

## RouterOS operations

Tikra uses these REST operations:

- list certificates
- upload a temporary CSR file
- sign a certificate request with the configured CA
- revoke an issued certificate by its Tikra name prefix
- revoke conflicting Tikra certificates before re-issuing for the same name
- export the leaf and CA certificates
- read exported certificate files
- remove temporary CSR and exported files

RouterOS limits `/file` text contents to under 60 KiB and `/file/read` responses
to 32 KiB per request. RouterOS retains issued certificates in its certificate
store, including revoked certificates. Tikra removes only its temporary CSR and
exported files. Tikra does not delete certificates from RouterOS, so revocation
keeps working for certificates that RouterOS reports as in use.

Some RouterOS configurations reject a request when a valid certificate has the
same common name. If RouterOS reports this conflict, Tikra revokes
only certificates it created itself: names matching its `tikra-` certificate
prefix with the same common name. Certificates created by RouterOS's own ACME client or
managed manually are never revoked automatically. If a conflicting certificate
does not belong to Tikra, issuance fails with the ACME error
`rejectedIdentifier`. Inspect the CA inventory locally to identify the conflict.

## Recovery after an interrupted operation

Tikra verifies the signature of the new certificate against the configured CA.
If validation, renaming or file cleanup fails, Tikra attempts to revoke the new
certificate only when exactly one new entry matches the CSR subject, public key
and issuer signature. If attribution is uncertain or revocation fails, look for
`ca.certificate.reconciliation_required`. Correlate the issuance ID and time
with the request logs and the CA inventory. Verify ownership and the certificate
fingerprint before manually revoking any unexpected issuance. A common name
alone does not identify a certificate. Check `ca.file.cleanup_failed` separately
for temporary files that need removal.

If Tikra stops during a revocation, `orders.revocation_started_at` can remain
set. A concurrent caller receiving `alreadyRevoked` should verify the outcome
of the first request. For recovery, stop writers, back up SQLite, and reconcile
the exact leaf with the CA. Record the confirmed revocation in `revoked_at` or
clear the reservation and retry if the leaf is still active. Clear the
reservation only after confirming the outcome.
