# 0016. Certificate revocation

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

A certificate may have to stop working before it expires: a stolen key, an agency that leaves. ADR-0007 requires relying
parties to refuse a certificate whose revocation status they cannot establish. This ADR covers the decision to revoke;
how it is published (CRL and OCSP) is added with steps 1.7b and 1.7c.

## Decision

- **Operators revoke** a certificate by serial number, giving a reason from RFC 5280 §5.3.1. `unspecified` is not offered,
  so that the record always says why; `certificateHold` is not either, because **revocation is final**.
- **A compromised key takes its renewals with it.** Whoever stole the key may have used it to renew, so revoking for
  `KEY_COMPROMISE` also revokes every certificate obtained from that one, directly or not. This is how OAuth 2.0 treats a
  stolen refresh token (RFC 9700 §4.14). Other reasons affect only the certificate named. A certificate revoked for
  another reason can later be reported as compromised; nothing else about a revocation can change.
- **Suspending an agency revokes all its certificates** and deletes its unused enrollment tokens, in one transaction. An
  operator who suspends an agency in an emergency expects its access to end. After reactivation it enrolls again with a
  new token.
- **Certificates outside the registry** (operators', issued by `ca-cli`; trust-ca's own) can be revoked too, but the
  request must say `"unrecorded": true`: otherwise a mistyped serial would look like a success. Their expiry is unknown,
  so the longest lifetime of an end-entity certificate, 7 days, is assumed.
- **trust-ca applies revocation to its own callers at once**, by looking in its database at every request. It does not
  need to ask its own CRL or OCSP responder.
- Revoking takes an exclusive lock on the agency and issuing takes a shared one (rule 5), so a certificate cannot slip
  through while its agency's are being revoked.

## Consequences

- Until CRL and OCSP are published, only trust-ca itself honours a revocation.
- Revoking an agency's compromised certificate cuts it off until it enrolls again, also if it renewed legitimately in
  the meantime: the two cases cannot be told apart.
- An operator can revoke their own certificate, even the last operator's. `ca-cli issue-operator` creates another.
