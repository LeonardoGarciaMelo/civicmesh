# 0014. Mutual TLS and client certificate roles in trust-ca

- **Status:** Accepted
- **Date:** 2026-12-25

## Context

ADR-0008 authenticates operators with client certificates, and ADR-0011 does the same for agencies that re-enroll. A
first-time agency has no certificate yet. trust-ca must therefore serve all three over HTTPS, and decide what each may
do.

## Decision

- **HTTPS only, TLS 1.3 only.** Every client is ours and recent; there is no legacy to support. (ADR-0016 later added a
  plain HTTP port for signed, public files only.)
- **trust-ca issues its own server certificate** from its issuing CA at startup (24 hours, new key in memory), and
  renews it in process after two thirds of its lifetime, as step-ca does. It is published as a Spring Boot SSL bundle,
  so Tomcat picks up the new one without a restart.
- **Client certificates are requested, not required** (`client-auth: want`). The TLS layer accepts only certificates
  that chain to the CivicMesh root and are within their dates; anything else fails the handshake.
- **The role comes from the organizational unit** of a certificate issued by this service's own issuing CA:
  `OU=Operators` → `OPERATOR`, `OU=Agencies` → `AGENCY`. This is sound because the CA, not the requester, writes the
  subject (ADR-0007). Kubernetes works the same way: it reads a user's groups from the certificate's `O` attribute.
- **`/v1/**`, the management API, requires `OPERATOR`.** Everything else stays denied (ADR-0006).
- **Operators create their key and CSR themselves** (for example with OpenSSL); `ca-cli issue-operator` signs it on the
  trust-ca host. This bootstraps the first operator.

## Consequences

- Clients need the root certificate as their trust anchor (`curl --cacert root-ca.crt`).
- Revocation was not checked at first; since ADR-0016, trust-ca refuses revoked certificates at every request.
- Certificates issued by `ca-cli` and trust-ca's own server certificates are not in the `issued_certificate` table,
  which only holds agencies'. Step 1.7 must cover them; meanwhile their serials are in the ceremony log and service log.
- If TLS is ever terminated by a proxy in front of trust-ca (phase 8), the proxy must pass TLS through: a client
  certificate forwarded in a header would have to be trusted differently.
