# 0013. CA private keys in PKCS #11 tokens (SoftHSM2 in development)

- **Status:** Accepted
- **Date:** 2026-12-20
- **Supersedes:** the "Key storage" section of [ADR-0007](0007-pki-hierarchy-and-certificate-profile.md) (PKCS #12
  files). The CSR-based ceremony of [ADR-0009](0009-issuing-ca-key-ceremony.md) is unchanged; its keystore files are
  replaced by token objects.

## Context

ADR-0007 stored the root and issuing CA private keys in passphrase-protected PKCS #12 files. Whoever can read such a
file and learn or guess its passphrase holds the CA. Real certificate authorities do not keep keys in files: they
keep them in a **hardware security module (HSM)**, which

- generates the key **inside** the device and never lets it out (the key is *non-extractable*);
- performs signatures internally, on request, after the caller logs in with a PIN;
- is driven through the vendor-neutral **PKCS #11** API (OASIS standard).

Examples: Thales Luna, Entrust nShield and Utimaco (data-centre HSMs), YubiHSM 2 and Nitrokey HSM (USB), AWS CloudHSM
and Google Cloud HSM (cloud, both reachable through PKCS #11 libraries). EJBCA, the CA a real deployment would use
(ADR-0012), talks to all of them through PKCS #11.

## Options considered

1. **Keep PKCS #12 files** — simple; not how CAs protect keys.
2. **A cloud KMS API** — real, but vendor-specific and impossible to run locally without a cloud account.
3. **PKCS #11, with SoftHSM2 in development and CI** — SoftHSM2 (from the OpenDNSSEC project) is a software token that
   implements PKCS #11. Products that integrate HSMs — OpenDNSSEC, EJBCA, PKI test suites — use it to develop and test
   without hardware. Switching to a hardware HSM means changing the PKCS #11 library path, not the code.

## Decision

Option 3.

- The **root** and **issuing** CA private keys are generated inside a PKCS #11 token, marked non-extractable and
  sensitive, and never exist outside it. Java uses them through the JDK's `SunPKCS11` provider: signatures are computed
  by the token.
- One token per CA, as with separate devices: the root's token belongs to the offline machine, the issuing CA's to the
  trust-ca host.
- The token **PIN** replaces the keystore passphrase as the secret. `ca-cli` prompts for it; trust-ca reads it from the
  environment (rule 6). Token storage lives outside the repository.
- Development and CI use **SoftHSM2** (`softhsm2` on Debian/Ubuntu, `softhsm` on Arch). Tests that exercise CA keys run
  against a real SoftHSM2 token and fail, rather than skip, when it is not installed (rule 8).
- In production, the same configuration points at a hardware or cloud HSM's PKCS #11 library.
- End-entity keys (agencies, operators) are out of scope: they belong to their owners, not to the CA.

## Consequences

- A stolen disk image of the trust-ca host no longer yields a usable CA key on real hardware. With SoftHSM2 the token
  files are still encrypted with a key derived from the PIN, so the protection matches PKCS #12 in development; the gain
  is that the code, the ceremony and the operational model are those of a real HSM deployment.
- Developers must install SoftHSM2 locally; CI installs it before running the tests.
- Backing up a CA key becomes an HSM operation (vendor key wrapping or token cloning); with SoftHSM2, a backup is a
  copy of the token directory kept as securely as the key itself.
- OpenBao (phase 8) keeps its role for the other secrets — database passwords, the token PIN itself.
