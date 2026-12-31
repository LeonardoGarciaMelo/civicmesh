# 0011. Certificate enrollment with EST (RFC 7030)

- **Status:** Accepted
- **Date:** 2026-12-18
- **Partially supersedes:** the endpoint design of [ADR-0008](0008-agency-onboarding-and-operator-authentication.md)
  (`POST /v1/enrollments`, `POST /v1/certificates/renewals`). Its rules — one-time tokens, the CA deciding the subject,
  a new key at every renewal, operator client certificates — stay in force.

## Context

ADR-0008 designed agency onboarding as a home-grown REST API. Real organisations do not invent certificate enrollment
protocols: standard protocols exist, with off-the-shelf clients, and CivicMesh is meant to mirror industry practice.

## Options considered

1. **Home-grown REST API** — simple to build, but no standard client can use it and nobody would recognise it.
2. **SCEP** (RFC 8894) — widespread in device management (MDM), but legacy: a shared challenge password and
   request encryption designed for plain HTTP.
3. **CMP** (RFC 4210 / RFC 9480) — very complete, used in telecom (3GPP) and industrial settings; heavyweight.
4. **ACME** (RFC 8555) — the best-known protocol (Let's Encrypt, step-ca, cert-manager). Built around proving control
   of a domain name; onboarding with a pre-shared credential goes through External Account Binding. Large: accounts,
   orders, challenges, nonces and a JWS-signed body on every request.
5. **EST** (RFC 7030) — *Enrollment over Secure Transport*, used by enterprise and government PKIs (EJBCA, network
   equipment, industrial IoT). Initial enrollment with a credential over HTTPS, renewal authenticated by the current
   certificate over mutual TLS: exactly the model of ADR-0008.

## Decision

trust-ca implements the **mandatory subset of EST** at `https://<trust-ca host>/.well-known/est` (RFC 7030 §3.2.2):

| Operation | Method and path | Authentication |
|---|---|---|
| CA certificates | `GET /cacerts` | **None**, as RFC 7030 §4.1.2 recommends: it only returns the public certificates `[issuing CA, root CA]`. Clients must still verify the root against its published fingerprint |
| Initial enrollment | `POST /simpleenroll` | **HTTP Basic** over TLS (§3.2.3): username = the agency code, password = the one-time enrollment token (ADR-0008) |
| Re-enrollment | `POST /simplereenroll` | **TLS client certificate** (§3.3.2): the agency's current, valid, unrevoked certificate |

- **Formats** follow the standard, not the project's JSON conventions: the request body is a base64-encoded
  DER PKCS #10 CSR (`application/pkcs10`); a success is `200` with a base64-encoded certs-only CMS message
  (`application/pkcs7-mime; smime-type=certs-only`, §4.2.3).
- **Errors** on EST endpoints are `4xx`/`5xx` with a plain-text, human-readable body, as §4.2.3 specifies, instead of
  RFC 9457 problem details. Rule 9 applies to CivicMesh's own APIs; a standard protocol keeps its own wire format.
- **Server policy** within what EST allows:
  - the CA sets subject and SAN from the agency registry; names in the CSR are ignored (ADR-0007);
  - re-enrollment must present a **new key** (*rekey*); a request with the current key (*renew*, §4.2.2) is refused
    (ADR-0008);
  - a suspended agency cannot enroll or re-enroll.
- **Retries (rule 4):** EST clients do not send `Idempotency-Key`. A repeated `simpleenroll` with the same token and
  the same public key returns the certificate already issued, so a client whose connection dropped after issuance
  can safely retry. The header is honoured when present.
- **Not implemented:** `/fullcmc` (full CMC), `/serverkeygen` (server-generated keys would contradict "a private key
  never leaves the machine where it was generated") and `/csrattrs` (optional).

Everything that is not EST is CivicMesh's own **management API** under `/v1` — registering agencies, issuing enrollment
tokens, revoking — with JSON, RFC 9457 errors and `Idempotency-Key` (rules 4 and 9), stored in PostgreSQL in the same
transaction as the change it protects. It is used by operators authenticated with client certificates (ADR-0008).

**Transport.** trust-ca serves HTTPS only. TLS client authentication is *requested but not required*: operators and
re-enrolling agencies present a certificate; a first-time agency cannot have one yet and authenticates with HTTP Basic.
trust-ca's own server certificate is issued by its issuing CA at startup and renewed in process, as dedicated CA
servers such as step-ca do.

## Consequences

- Any standards-compliant EST client can enroll with CivicMesh, so tests can use an off-the-shelf client instead of
  only our own code.
- `/cacerts` is a deliberate, documented exception to deny-by-default; the deny-by-default test lists it explicitly.
- Two wire conventions coexist in one service: EST's on `/.well-known/est`, CivicMesh's on `/v1`.
- Enrollment through ACME (for example by cert-manager in phase 8) remains possible later as an additional front end
  to the same issuance service.

## Amendments

- **2026-12-30:** the `Idempotency-Key` header is ignored on EST endpoints rather than honoured: the token and public
  key already identify a retry, and EST clients do not send the header.
- **2026-12-30:** `/csrattrs` is implemented and public. GlobalSign's EST client, used to test interoperability, showed
  that trust-ca answered `401`, while RFC 7030 §4.5 says servers should not require authentication there. It announces
  the only accepted kind of request: a P-256 key, with ECDSA and SHA-256. The answer is fixed and reveals nothing secret.
- **2026-12-30:** details of `/simplereenroll`. Each renewed certificate records which one it was requested with; the same
  certificate asking for the same new key gets the same answer, so a lost response can be retried. The expiry is checked
  on every request, because TLS only checks it when the connection opens. Only the certificate counts there, and only the
  token on `/simpleenroll`. A certificate may be renewed more than once, with different keys: an agency that loses a new
  key before installing it can try again. A thief with a valid key could therefore keep renewing until the certificate is
  revoked, which also revokes what was renewed from it (ADR-0016).
