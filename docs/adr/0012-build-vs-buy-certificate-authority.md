# 0012. Build vs buy: the certificate authority

- **Status:** Accepted
- **Date:** 2026-12-20

## Context

CivicMesh builds its own certificate authority, trust-ca (phase 1). In a real deployment, an organisation — a
government included — would not write a CA: it would run an established product.

| Product | Kind | Typical users |
|---|---|---|
| **EJBCA** (Keyfactor) | Open-source and enterprise, self-hosted | Governments and large enterprises, notably in Europe |
| **step-ca** (Smallstep) | Open-source, self-hosted | Internal service PKI, DevOps teams |
| **OpenBao / Vault PKI** | Secrets engine, self-hosted | Platform teams already running OpenBao or Vault |
| **Cloud private CAs** | Managed service (AWS Private CA, Google CAS) | Cloud-native organisations |

Self-hosting one of these keeps the keys inside the organisation; "not trusting a third party" is therefore **not** a
reason to write a CA. A new CA is also *less* trustworthy than a mature product, which has years of audits and fixes
behind it.

## Decision

Build trust-ca anyway, **as a learning instrument, and say so**:

- **Why build it:** the project's purpose is to understand public key infrastructure from the inside — chains,
  constraints, proof of possession, revocation — knowledge needed even when operating or integrating a product
  such as EJBCA.
- **In production, CivicMesh would run EJBCA** (open-source, self-hosted, widely used by governments). trust-ca plays
  that role and nothing more.
- **trust-ca must stay replaceable**, so that no other component depends on it being home-grown:
  - it speaks **only standard protocols**: EST for enrollment (ADR-0011), CRL and OCSP for revocation;
  - its certificate profile is standard X.509 (ADR-0007), verified with OpenSSL and the JDK's PKIX validator;
  - its CA keys sit behind the standard **PKCS #11** interface, as an HSM-backed product's would (ADR-0013).
- **Proof, in phase 8:** replace trust-ca with EJBCA in the deployment and show the agencies keep working unchanged.

## Consequences

- The README and portfolio material present trust-ca with this framing, never as "a more secure CA".
- Any feature added to trust-ca must be expressible in standard protocols; a CivicMesh-only extension would break
  replaceability and needs its own ADR.
- Phase 8 gains a concrete deliverable: the EJBCA swap.
