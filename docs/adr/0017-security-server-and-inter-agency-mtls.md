# 0017. Security server and mutual TLS between agencies

- **Status:** Accepted
- **Date:** 2026-12-31

## Context

Agencies have certificates (ADR-0011) but nothing that uses them yet. SPEC §1.3 puts a **security server** in front of
each agency, as X-Road does: the agency's own systems talk to it, and only it talks to other agencies. Phase 1 needs the
trusted connection; signed messages and audit come in phase 3.

## Decision

- **One program, `services/security-server`, run once per agency** with that agency's certificate. It learns which agency
  it speaks for from the certificate, not from a setting that could disagree with it.
- **Mutual TLS 1.3 on the exchange port, client certificate required.** Both sides trust the CivicMesh root and nothing
  else. Only a certificate with `OU=Agencies` identifies a caller; operators and platform services are refused.
- **An agency is called by the name in its certificate**, `https://{code}.agencies.civicmesh.test`, so that TLS host name
  verification proves that the *intended* agency answered. A peer configured under any other name is refused at startup.
- **Health probes have their own port**, plain HTTP and bound to `127.0.0.1` by default: Docker and Kubernetes probes have
  no certificate. Separating the management port is common practice.
- **Peers are checked every minute** and a change is logged. This finds a broken connection before somebody needs it.
- **Revocation is checked by the JDK's own `PKIXRevocationChecker`**, for the agency's certificate and the issuing CA's:
  OCSP, then the CRL, otherwise refuse, as ADR-0007 requires.
  - *When calling*, during the TLS handshake, before any data is sent. TLS sessions are not resumed after a second,
    because a resumed session skips the check.
  - *When called*, at every request, in the application. Spring Boot does not pass a trust manager on to Tomcat, and this
    also covers connections that were open before the revocation. The caller gets `401`, the log says why.
- **The security server obtains and renews its own certificate** over EST. The first start exchanges a one-time token for
  it; after 16 of its 24 hours it is renewed, with a new key, and replaced without a restart. A separate agent such as
  certmonger or step is equally common, but would be one more thing to install and watch in every agency.
  - *A lost answer costs nothing.* The new key is saved before the request is sent, and trust-ca gives the same key the
    same certificate again. A failed renewal is retried every 5 minutes, for the remaining 8 hours.
  - *What trust-ca returns is checked*: it must be for our key and our agency, and lead to the root.
- **Key and certificate are kept in one file, readable only by its owner (`0600`)**, outside the repository, and replaced
  in one step, so they always belong together. The server refuses a file that others can read, as ssh does.

## Consequences

- Peer addresses are configured by hand. X-Road distributes them in a signed global configuration; CivicMesh has two
  agencies for now, and real DNS or Kubernetes service names can carry the same host names later.
- The identity file must survive restarts. If it is lost, or the server is down for longer than its certificate lasts, an
  operator must create a new token. The same goes after a suspension: a revoked certificate cannot be renewed.
- In phase 8, on Kubernetes, cert-manager may take over enrollment and renewal; it is what most clusters use.
- Whoever can read the key file can act as the agency until the certificate expires or is revoked. X-Road can keep this
  key in an HSM; the PKCS #11 support of ADR-0013 makes that possible here too.
- trust-ca's plain HTTP port becomes critical: if neither OCSP nor a CRL downloaded earlier is available, agencies stop
  talking to each other. The root CA's CRL must be published too (`TRUST_CA_ROOT_CRL`).
- Every request received costs a question to the OCSP responder. When phase 3 brings real traffic, answers should be
  cached for part of the 10 minutes they are valid, as X-Road does.
- An OCSP answer of "unknown" also leads to the CRL, so a certificate missing from trust-ca's records is accepted if it
  is not listed there.
- An OCSP responder that hangs, instead of refusing connections, holds a check for up to 15 seconds, the JDK's default,
  longer than callers wait. The container image of step 1.9 should shorten it (`com.sun.security.ocsp.timeout`).
- TLS must reach the security server untouched: a load balancer in front of it must pass it through.
