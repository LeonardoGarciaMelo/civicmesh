# 0007. PKI hierarchy and certificate profile

- **Status:** Accepted — "Key storage" superseded by [ADR-0013](0013-ca-keys-in-pkcs11-tokens.md) (PKCS #11)
- **Date:** 2026-12-01

## Context

Phase 1 builds the trust layer: every agency and operator gets an X.509 certificate from a CivicMesh
certificate authority, and all service-to-service traffic uses mutual TLS. Choices made here are hard to change
later — every certificate, client and trust store depends on them — so they are fixed up front, based on public
standards:

- RFC 5280 — X.509 certificate and CRL profile
- RFC 2986 — PKCS #10 certificate signing requests
- RFC 6960 — OCSP
- RFC 8446 — TLS 1.3
- RFC 9525 — service identity in TLS (hostname verification)
- NIST SP 800-57 Part 1 — key-strength equivalences
- CA/Browser Forum Baseline Requirements — used as a reference for good practice, not as a compliance target

## Options considered

**Key algorithm**

1. **RSA 3072** — universal support; large keys and signatures, slow key generation.
2. **ECDSA (NIST P-256 / P-384)** — ~128 / ~192-bit security (NIST SP 800-57) with small keys and signatures;
   fully supported by the JDK, BouncyCastle, TLS 1.3 and OCSP tooling.
3. **Ed25519** — modern and fast, but uneven support for certificates, TLS client authentication and OCSP in
   the Java ecosystem.

**Hierarchy**

1. **Single online CA** — simple, but its compromise means rebuilding trust everywhere.
2. **Offline root + online issuing CA** — a compromised issuing CA can be revoked and replaced by the root,
   while every trust store keeps the same anchor.

## Decision

### Hierarchy

```
Root CA (offline)          ECDSA P-384, self-signed, 10 years
 └─ Issuing CA (online)    ECDSA P-384, signed by root, 1 year, runs inside trust-ca
     ├─ Agency certificate      ECDSA P-256, 24 hours
     ├─ Operator certificate    ECDSA P-256, 7 days (see ADR-0008)
     └─ OCSP responder cert     ECDSA P-256, short-lived (profile fixed in step 1.7)
```

- The **root CA** key never touches a running service. It is generated and used only by an offline command-line
  tool, to sign issuing CA certificates and their CRL.
- The **issuing CA** lives in the trust-ca service and signs all end-entity certificates. Rotating it yearly
  rehearses the procedure needed after a compromise.
- CA keys use **P-384** because they are long-lived and sign everything below them; end-entity keys use
  **P-256**, which is sufficient for short-lived certificates and cheaper for every TLS handshake. The signature
  algorithm follows the signer's key: certificates signed by a CA use `ecdsa-with-SHA384`.

### Names

- No `C` (country) attribute: ISO 3166 codes belong to real countries (ADR-0004).
- Subject DNs: `O=CivicMesh, OU=<Root CA | Issuing CA | Agencies | Operators>, CN=<name>`.
- Agency identity is carried in the **Subject Alternative Name** as a DNS name,
  `<agency-id>.agencies.civicmesh.test`. TLS clients verify hosts against the SAN only; the CN is not used for
  identity (RFC 9525). `.test` is reserved by RFC 6761.
- **The CA decides the subject.** Names requested in a CSR are ignored; the subject and SAN come from the agency
  registry in trust-ca. Otherwise an agency could request a certificate in another agency's name.

### Extensions

| Extension | Root CA | Issuing CA | Agency | Operator |
|---|---|---|---|---|
| Basic Constraints (critical) | CA, pathLen 1 | CA, pathLen 0 | not CA | not CA |
| Key Usage (critical) | keyCertSign, cRLSign | keyCertSign, cRLSign | digitalSignature | digitalSignature |
| Extended Key Usage | — | — | serverAuth, clientAuth | clientAuth |
| Subject Key Identifier | ✓ | ✓ | ✓ | ✓ |
| Authority Key Identifier | — | ✓ | ✓ | ✓ |
| Subject Alternative Name | — | — | DNS name | — |
| CRL Distribution Points | — | ✓ (root CRL) | ✓ | ✓ |
| Authority Information Access | — | — | OCSP + CA issuers URLs | OCSP + CA issuers URLs |

- `pathLen 0` on the issuing CA means it can sign end-entity certificates but cannot create further CAs.
- Agencies get both `serverAuth` and `clientAuth` because, in mTLS, each agency is a server for some calls and a
  client for others. Operators only connect as clients.

### Serial numbers and validity

- Serial numbers are **128 bits from a CSPRNG**, forced positive (RFC 5280 §4.1.2.2 allows up to 20 octets;
  the CA/B Forum requires at least 64 random bits). They are unpredictable, need no shared counter (so no
  read-then-write race), and uniqueness is still enforced by a database constraint.
- `notBefore` is backdated by **5 minutes** to tolerate clock skew between machines.
- End-entity certificates are renewed automatically once **two thirds** of their lifetime has elapsed (16 hours
  for a 24-hour agency certificate), leaving 8 hours to retry on failure.
- Operator certificates last **7 days** instead of 24 hours: operators are people, who are absent on weekends
  and holidays, and an expired certificate cannot be renewed (ADR-0008).

### Key storage

- Phase 1: CA keys are stored in **PKCS #12** files encrypted with a passphrase of at least 16 characters:
  AES-256 with a key derived by PBKDF2-HMAC-SHA256 using **600,000 iterations** (OWASP Password Storage Cheat
  Sheet), not the JDK default of 10,000. The file MAC uses the same count, and the public certificate inside the
  file is not encrypted, so neither offers attackers a cheaper way to test passphrases. Key files are owner-readable
  only (`0600`) and live **outside the repository**; the CA tool refuses to write inside a git working tree
  (rule 6).
- The root CA passphrase is typed at an interactive prompt during the key ceremony and is never stored in `.env`.
  The issuing CA's keystore path and passphrase reach trust-ca through the environment.
- Phase 8: the issuing CA key moves to OpenBao, so the service never holds it on disk.
- Tests generate all key material at runtime and never read these files.

### Revocation checking

Relying parties validate the chain up to the root, the validity period, the key usage and the revocation status
through OCSP, falling back to the CRL. **If the revocation status cannot be determined, the connection is
refused (fail closed).** The publication details of CRL and OCSP are recorded in a dedicated ADR in step 1.7.

## Consequences

- Every component trusts exactly one anchor: the CivicMesh root certificate.
- Short-lived certificates make renewal a routine, automated path that is tested constantly.
- Fail-closed revocation checking makes the OCSP responder a critical dependency; it must be highly available
  (addressed in phase 8), and the CRL provides a fallback.
- Changing the algorithm or the hierarchy later means reissuing every certificate. This ADR should only be
  superseded deliberately.
