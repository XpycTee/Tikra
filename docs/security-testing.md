---
title: Security Testing and Release Checklist
description: "Automated and manual security testing guidance for Tikra, including staging checks and release criteria."
---

# Security testing and release checklist

This guide describes the security checks used for Tikra changes and releases. It
separates checks that run automatically in GitHub Actions from manual checks that
need a running service and a reviewer.

## Scope and safety

- Run active tests only against a Tikra instance that you own or are authorized
  to test.
- Use a separate staging environment with a test database, test account keys,
  controlled DNS records, and `DummyCAProvider` where possible.
- Never use production CA credentials, real EAB secrets, or production customer
  accounts in CI or security tests.
- Do not run destructive scans, password attacks, unrestricted fuzzing, or DoS
  tests against production.
- Agree on target, time window, request rate, stop conditions, and reporting
  contacts before testing a shared staging environment.
- Redact JWS payloads, account keys, EAB material, certificates, and personal
  data from logs and reports.

## Automated checks on pull requests

The `Tests` workflow runs these checks:

| Check | Purpose | What it does not prove |
| --- | --- | --- |
| `pytest` | Exercises application behavior and security regression cases, including JWS, nonce, EAB, ownership, CSR, domain policy, and ACME state transitions. | It does not replace testing against the built container or a real deployment. |
| `pip-audit` | Finds known advisories affecting pinned/runtime Python dependencies. | No finding does not mean a dependency has no unknown vulnerabilities. |
| Bandit | Reports selected high-confidence, high-severity Python findings. | It is not a full security review; findings outside configured thresholds still need review when relevant. |
| Gitleaks | Scans repository changes for likely secrets. | It cannot confirm that an exposed credential was rotated. Rotate any confirmed leaked secret. |
| Spectral | Lints the generated FastAPI OpenAPI document against the configured Spectral ruleset. | Tikra's ACME protocol contract is not fully represented by OpenAPI. This does not test JWS, nonce, ownership, or ACME state behavior. |
| Container smoke job | Builds the Docker image, starts an isolated debug instance, and checks health, directory, nonce headers, and invalid-nonce rejection over HTTP. | It is a smoke test, not a full DAST scan or production configuration test. |

The ACME directory is served at `/directory`; it is distinct from FastAPI's
`/openapi.json`. HTTP documentation routes are disabled by default. Generate
the schema with `app.openapi()` in CI and check the public directory separately.

## Manual staging checks

Run these checks against a dedicated staging instance. Record the build/version,
date, tester, result, and sanitized evidence for each check.

### 1. Confirm the test environment

- [ ] Confirm the target hostname/IP is in scope and resolves to the staging
  instance.
- [ ] Confirm staging uses a separate database and test credentials.
- [ ] Confirm the CA provider is a test provider, or that RouterOS is a dedicated
  test CA with no production impact.
- [ ] Confirm DNS challenge records are controlled by the test team.
- [ ] Confirm validation skipping is disabled unless that specific mode is under
  test and EAB is configured as required.
- [ ] Confirm request limits, test window, and stop contact.

### 2. Check exposed HTTP behavior

- [ ] Fetch `/directory`; verify endpoint URLs use the configured public scheme,
  host, port, and base path.
- [ ] Check `GET` and `HEAD /new-nonce`; verify expected status and a fresh
  `Replay-Nonce` header.
- [ ] Check representative responses for `Cache-Control: no-store`.
- [ ] Check problem JSON, fresh nonces and security headers on 404, 405 and
  malformed requests. Verify that Docker reports healthy on the configured port.
- [ ] Check `/livez` and `/readyz`; confirm they do not disclose secrets,
  credentials, stack traces, or unnecessary internal details.
- [ ] Review whether `/docs`, `/redoc`, and `/openapi.json` should be exposed in
  the target deployment. Confirm the observed behavior matches deployment policy.
- [ ] Confirm only intended listener ports are reachable from the test network.

### 3. Check TLS and deployment configuration

- [ ] If the deployment uses direct HTTPS, verify the certificate, hostname,
  validity, and supported TLS configuration with an approved TLS checker such as
  `testssl.sh` or `sslyze`.
- [ ] If TLS terminates at a reverse proxy, verify the public endpoint uses HTTPS
  and that proxy trust settings do not trust untrusted clients.
- [ ] Check that database files, EAB configuration, private keys, and RouterOS
  credentials are not exposed through HTTP, image contents, or logs.
- [ ] Confirm RouterOS REST uses HTTPS where available and its dedicated test
  credentials have only the required permissions.

### 4. Check ACME authentication and replay protection

Using test accounts and a proxy such as Burp Suite or OWASP ZAP in manual mode:

- [ ] Send a request with an invalid signature; expect an ACME error and no
  unintended state change.
- [ ] Change the protected JWS `url` to another endpoint; expect rejection.
- [ ] Reuse a consumed nonce; expect `badNonce` and no unintended state change.
- [ ] Send malformed protected headers and invalid `kid`/`jwk` combinations;
  expect protocol errors rather than an unhandled server error.
- [ ] If EAB is enabled, verify missing, wrong-key, wrong-`kid`, and tampered EAB
  bindings are rejected.
- [ ] Do not use JWT-specific tooling as a substitute for ACME JWS/JWK checks.

### 5. Check account isolation and ACME business logic

Create two accounts, A and B, and create resources owned by A:

- [ ] Authenticate as B and try to read A's order and authorization.
- [ ] Authenticate as B and try to submit A's challenge, finalize A's order,
  download A's certificate, or revoke it where the protocol permits the attempt.
- [ ] Confirm foreign resources are not disclosed or changed. Record expected
  ACME problem type and status, not only the status code.
- [ ] Try invalid operation order: finalize before authorization is valid,
  repeat challenge completion, and repeat certificate revocation.
- [ ] Verify malformed CSR and CSR identifiers that do not match the order are
  rejected before signing.
- [ ] Check that the CSR suite covers forbidden CA usages, non-DNS SANs, missing
  SAN and mismatched CN. Confirm the CA inventory is unchanged on rejection.
- [ ] Verify challenge polling leaves state unchanged and a failed authorization
  stays invalid after subsequent acknowledgements, including another type.
- [ ] Verify disallowed domains and wildcard handling match `TIKRA_ALLOWED_DOMAINS`.
- [ ] With the test CA, complete one successful issuance and download flow, then
  confirm the certificate SANs match the authorized order.

Do not attempt to revoke or replace production certificates during testing.

### 6. Run limited DAST only when needed

- [ ] Run ZAP baseline/API checks against the staging URL with an explicit target
  scope and a low request rate.
- [ ] Run Nuclei only with reviewed, relevant templates. Exclude destructive,
  denial-of-service, and out-of-scope templates.
- [ ] Treat scanner output as a lead. Confirm each report manually with a
  reproducible request and response before calling it a vulnerability.
- [ ] Avoid broad content discovery and active fuzzing unless separately
  approved, rate-limited, and isolated from production dependencies.

### 7. Check races and rate limits when applicable

- [ ] If a release changes nonce consumption, challenge validation, finalization,
  revocation, or database writes, exercise duplicate and concurrent requests on
  staging with a small, agreed request count.
- [ ] Confirm resource state remains consistent and duplicate operations do not
  cause duplicate issuance or unintended side effects.
- [ ] Only test for `429 Too Many Requests` where a rate-limit policy is
  explicitly implemented and documented. The presence of an ACME `rateLimited`
  error type alone does not demonstrate that a limiter is configured.
- [ ] Do not run DoS or high-volume load tests as part of this checklist.

### 8. Review credentials before release

- [ ] Scan the candidate tree and all local refs, including tool checkpoints.
  Review individual matches in tests and examples without printing secrets.
- [ ] Rotate exposed EAB keys and RouterOS passwords everywhere they were used.
  Restart instances using environment variables and verify profile reloads for
  file-backed configurations. Review accounts registered during the exposure:
  rotating an EAB secret does not invalidate existing account keys.
- [ ] Check backups, clones and CI artifacts. Record the owner and evidence of
  rotation separately from repository cleanup. Verify Git integrity after cleanup.
- [ ] Check for legacy private or symmetric account keys in existing databases
  and backups. Retire affected credentials and re-enroll with fresh keys.

## Release checklist

Complete this checklist for each release candidate. Mark every item **Pass**,
**Fail**, or **N/A**; explain every N/A. A release owner records the final
decision.

| Status | Check | Evidence / owner |
| --- | --- | --- |
| [ ] | Full `pytest` suite passes on the release candidate. | |
| [ ] | `pip-audit` completes with no unresolved critical/high dependency advisory, or an approved exception is documented. | |
| [ ] | Bandit completes; relevant findings are reviewed and any accepted exceptions are documented. | |
| [ ] | Gitleaks reports no unhandled secret. Any confirmed exposed secret has been revoked/rotated. | |
| [ ] | OpenAPI generation and Spectral validation pass; ACME `/directory` changes are reviewed separately. | |
| [ ] | Container build and HTTP smoke job pass. | |
| [ ] | Manual staging checks are complete for the changed security-sensitive areas. | |
| [ ] | Cross-account isolation, JWS URL binding, nonce single-use, and relevant EAB behavior are covered by tests or documented manual evidence. | |
| [ ] | TLS, listener exposure, and runtime secrets match deployment policy. | |
| [ ] | No confirmed unresolved critical or high security finding remains. | |
| [ ] | Every accepted medium/low finding has a documented owner, rationale, and target date. | |
| [ ] | Test artifacts and reports are sanitized; no production secrets or customer data are attached. | |

### Release decision

**Stop the release** if a security regression test fails, a secret is exposed and
not rotated, a critical/high finding is confirmed and unresolved, or testing
shows an ACME authentication/replay bypass or cross-account data access.

Medium and low findings may be accepted only when the risk, owner, and fix date
are recorded. Retest every fix with the original reproduction and add a
regression test where practical.

## Reporting findings

For each confirmed issue, record:

- affected version, endpoint, and deployment mode;
- prerequisites and a minimal sanitized reproduction;
- expected and actual behavior, including ACME problem type and HTTP status;
- impact and severity with the reasoning used;
- evidence with tokens, keys, personal data, and certificate material redacted;
- remediation owner, target date, and retest result.

Immediately notify the release/security owner about a confirmed critical issue.
