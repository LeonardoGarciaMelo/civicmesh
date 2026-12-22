# 0009. Issuing CA key ceremony

- **Status:** Accepted — keystore files replaced by HSM tokens in [ADR-0013](0013-ca-keys-in-pkcs11-tokens.md)
- **Date:** 2026-12-05

## Context

ADR-0007 puts the root CA key on an offline machine and the issuing CA key inside trust-ca. The root must sign the
issuing CA certificate, so something has to cross the gap between the two machines. The question is what.

## Options considered

1. **Generate everything on the root machine** — the offline tool creates the issuing key, signs it and exports a
   keystore that is carried to the trust-ca host. Simple, but the issuing CA **private key travels**: on removable
   media and through two machines, where any forgotten copy is a leak.
2. **Generate the key where it will live (CSR flow)** — the trust-ca host creates the key and a CSR; only the CSR goes
   to the root machine, and only the signed certificate comes back. This is how `keytool`, OpenSSL-based CAs and
   commercial CAs work.

## Decision

Option 2, as three `ca-cli` commands:

| Step | Command | Machine | Crosses the gap |
|---|---|---|---|
| 1 | `issuing-request` | trust-ca host | → the CSR (public) |
| 2 | `issuing-sign` | offline root machine | ← the certificate (public) |
| 3 | `issuing-install` | trust-ca host | — |

- **Step 1** generates the P-384 key and stores it in a hardened PKCS #12 keystore with a self-signed placeholder
  certificate (a keystore cannot hold a key without one — the same approach as `keytool -genkeypair`). The
  placeholder is explicitly not a CA.
- **Step 2** verifies the CSR (proof of possession, P-384 key) before touching the root key, ignores the name inside
  it and sets the subject itself (ADR-0007). It refuses to issue a certificate that would outlive the root.
- **Step 3** checks that the certificate certifies the key in the keystore, that it is an issuing CA (`pathLen 0`) and
  that it validates against the given root certificate with the JDK's PKIX validator (RFC 5280 §6). Only then does it
  replace the placeholder with the chain `[issuing CA, root CA]`, atomically.

The issuing CA certificate's CRL Distribution Point is an **`http://`** URL, defaulting to
`http://pki.civicmesh.test/crl/root-ca.crl`. CRLs are signed, so their integrity does not depend on the transport,
and HTTPS would make revocation checking depend on validating yet another certificate first. trust-ca starts serving
this CRL in step 1.7.

## Consequences

- No private key ever leaves the machine where it was generated.
- The ceremony has more steps, each printing what must be recorded in the ceremony log (serials and fingerprints).
- A certificate signed for the wrong request, by the wrong root or after expiry cannot be installed.
- The CRL URL is written into a certificate valid for a year, so the PKI host name is effectively fixed for that
  time. Changing it requires re-signing the issuing CA.
