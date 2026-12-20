# 0008. Agency onboarding and operator authentication

- **Status:** Accepted — endpoint design superseded by [ADR-0011](0011-certificate-enrollment-with-est.md) (EST)
- **Date:** 2026-12-01

## Context

A CSR proves that the requester holds a private key (*proof of possession*), but not **who** the requester is.
The CA needs a separate way to know that a CSR claiming to be the Traffic Department really comes from it.
After that first certificate, agencies renew automatically every day.

Operators, the people who register agencies and revoke certificates, also need to authenticate. Citizen and
civil-servant login (OIDC, phase 2) does not exist yet, and rule 2 forbids unauthenticated endpoints.

## Options considered

**First enrollment**

1. **Operator approves each CSR manually** — strong, but makes every enrollment a human workflow.
2. **One-time enrollment token** — an operator registers the agency and generates a token, which is delivered
   to the agency out of band; the agency submits it together with its CSR.
3. **Shared secret per agency** — reusable, so a leak keeps working until noticed.

**Operator authentication**

1. **Static API key** — a long-lived secret, typically shared and rarely rotated.
2. **Client certificate (mTLS) issued by the CivicMesh CA** — the same trust mechanism as everything else in
   phase 1.
3. **Wait for phase 2** — leaves the CA without any operator function until then.

## Decision

### Agency enrollment with a one-time token

1. An operator **registers the agency** in trust-ca (identifier such as `traffic-department` and display name).
   The registry is the only source of certificate subjects (ADR-0007).
2. The operator **generates an enrollment token** for that agency:
   - 256 bits from a CSPRNG, shown **once** to the operator and delivered to the agency out of band (in a real
     deployment, alongside identity checks on the organization);
   - stored only as a **SHA-256 hash** — a database leak does not reveal usable tokens. A fast hash is enough
     because the token is random and high-entropy; slow password hashes (bcrypt, Argon2) exist to protect
     *low*-entropy human passwords;
   - valid for **4 hours** and usable **once**.
3. The agency generates its own key pair, then sends `POST /v1/enrollments` with the CSR and the token.
4. trust-ca **atomically consumes** the token, using a single conditional update ("mark as used where not yet
   used and not expired"). Two concurrent requests with the same token cannot both succeed. A concurrency test
   proves it (rule 5).
5. trust-ca validates the CSR (signature, P-256 key, key not already in use), ignores the requested names and
   issues the certificate with the registry's subject.

### Renewal

`POST /v1/certificates/renewals` over mTLS, authenticated by the agency's **current, valid, non-revoked**
certificate. The request must contain a **new key pair**: reusing a key would carry a possibly compromised key
forward forever. The new certificate gets the same subject; the old one simply expires within hours.

An agency whose certificate has already expired or been revoked cannot renew. It must enroll again with a new
token. This guarantees that revocation is final.

### Operator authentication

Operators authenticate with **client certificates** (`OU=Operators`, EKU `clientAuth` only) over mTLS. The first
operator certificate is issued by the offline CA tool (bootstrap); later ones are issued through trust-ca by an
existing operator.

Operator certificates last **7 days**, not 24 hours. Agency certificates are renewed by software, which never
forgets; operators are people. With a 24-hour certificate, an operator returning from a weekend would find it
expired, and an expired certificate cannot be renewed. Seven days covers normal absences while remaining
short-lived. Operator tooling renews the certificate transparently whenever it is used after two thirds of its
lifetime. An operator whose certificate expires anyway gets a new one from another operator.

The professional end state is the model used by tools such as Teleport and Smallstep: a person logs in with MFA
and receives a certificate for one work shift (about 8 hours), so that **login, not the previous certificate**, is
what proves identity. That requires the identity provider of phase 2 and will be recorded in a new ADR then.

### API conventions

- All write endpoints accept an `Idempotency-Key` header (rule 4). A retried enrollment returns the certificate
  issued by the first attempt instead of failing because the token was already used.
- Tokens, keys and certificates are never logged; logs carry the agency identifier and the certificate serial
  number only (rule 7).

## Consequences

- Onboarding needs one human step (delivering the token); everything after it is automated.
- Token consumption is the main read-then-write race in this phase and is covered by a concurrency test.
- Operators hold powerful certificates. Their 7-day lifetime limits the damage of a stolen one, and revocation
  stops it immediately; phase 2 shortens it further by tying issuance to an MFA login.
- The bootstrap operator certificate requires access to the issuing CA keystore, so it is a privileged,
  documented, manual procedure.
