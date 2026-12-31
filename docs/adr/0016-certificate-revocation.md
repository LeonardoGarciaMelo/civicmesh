# 0016. Certificate revocation

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

A certificate may have to stop working before it expires: a stolen key, an agency that leaves. ADR-0007 requires relying
parties to refuse a certificate whose revocation status they cannot establish. This ADR covers the decision to revoke
and its publication through a CRL. OCSP is added with step 1.7c.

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

**The CRL**

- The issuing CA signs a full CRL (RFC 5280 §5), at the address already written in every certificate. It is valid for **2
  hours** and signed again every **30 minutes**, or within a minute of a revocation. Enterprise CAs often sign one a day,
  but agency certificates themselves last a day: a relying party caching such a list would learn of a revocation too late.
- The list is signed by a job that compares the database with the last list, not while revoking. If the HSM is
  unavailable, the revocation is still recorded and the list follows.
- Its number grows across restarts and instances: it is kept in PostgreSQL, and a lock lets one instance sign at a time.
- It is served, with the issuing CA's certificate, on a **second port over plain HTTP** (8080 by default), as ADR-0009
  requires. Every other request without TLS is refused.

**The root CA's CRL** covers the issuing CA's certificate and is signed offline, with `ca-cli root-crl`, at a key ceremony.

- It is valid for **one year**, as long as an issuing CA certificate, because the root leaves its safe once a year.
- The offline machine keeps no records: each list is made from the previous one, and the tool demands either that file or
  an explicit `--first`. Forgetting it would silently bring a revoked CA back.
- trust-ca publishes the file next to its own CRL. It refuses to start with a list the root did not sign, or one that
  revokes its own issuing CA. A missing or expired list is only logged: renewals and revocations must keep working.

## Consequences

- A relying party that uses the CRL may accept a revoked certificate until its copy expires, at most 2 hours. OCSP will
  shorten this.
- If trust-ca is down for more than 1.5 hours the CRL may expire, and relying parties must then refuse every certificate.
- An expired root CRL makes relying parties refuse every certificate. trust-ca warns every day of its last 30 days.
- Revoking an issuing CA needs an extra ceremony, and relying parties may hold the old root CRL for up to a year. In that
  emergency every agency must be told to fetch the new list. OCSP does not help: a responder covers its own CA.
- The CRL address does not say which issuing CA key signed it. Before the yearly ceremony replaces that key, certificates
  must get an address per CA, or the old ones could no longer be checked.
- Revoking an agency's compromised certificate cuts it off until it enrolls again, also if it renewed legitimately in
  the meantime: the two cases cannot be told apart.
- An operator can revoke their own certificate, even the last operator's. `ca-cli issue-operator` creates another.
