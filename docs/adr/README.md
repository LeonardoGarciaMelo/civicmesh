# Architecture Decision Records

An ADR captures one significant decision: its context, the options considered, the choice and its
consequences. ADRs are immutable once accepted — a decision is changed by a **new** ADR that supersedes
the old one, so the history of *why* is never lost.

Format: a lightweight [MADR](https://adr.github.io/madr/). Copy [template.md](template.md) to
`NNNN-short-title.md` with the next number.

| # | Decision | Status |
|---|---|---|
| [0001](0001-record-architecture-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-maven-multi-module-monorepo.md) | Maven multi-module monorepo | Accepted |
| [0003](0003-database-per-service.md) | One database per service | Accepted |
| [0004](0004-fictional-country-and-agencies.md) | Fictional country and agencies | Accepted |
| [0005](0005-rfc-9457-errors-on-spring-problem-detail.md) | RFC 9457 errors on Spring's native ProblemDetail | Accepted |
| [0006](0006-deny-by-default-security-baseline.md) | Deny-by-default security baseline | Accepted |
| [0007](0007-pki-hierarchy-and-certificate-profile.md) | PKI hierarchy and certificate profile | Accepted (key storage superseded by 0013) |
| [0008](0008-agency-onboarding-and-operator-authentication.md) | Agency onboarding and operator authentication | Accepted (endpoints superseded by 0011) |
| [0009](0009-issuing-ca-key-ceremony.md) | Issuing CA key ceremony | Accepted |
| [0010](0010-persistence-with-jpa-and-flyway.md) | Persistence with JPA/Hibernate and Flyway | Accepted |
| [0011](0011-certificate-enrollment-with-est.md) | Certificate enrollment with EST (RFC 7030) | Accepted |
| [0012](0012-build-vs-buy-certificate-authority.md) | Build vs buy: the certificate authority | Accepted |
| [0013](0013-ca-keys-in-pkcs11-tokens.md) | CA private keys in PKCS #11 tokens (SoftHSM2 in development) | Accepted |
| [0014](0014-mutual-tls-and-client-certificate-roles.md) | Mutual TLS and client certificate roles in trust-ca | Accepted |
| [0015](0015-management-api-idempotency-and-csrf.md) | Management API: idempotency and cross-site requests | Accepted |
| [0016](0016-certificate-revocation.md) | Certificate revocation | Accepted |
| [0017](0017-security-server-and-inter-agency-mtls.md) | Security server and mutual TLS between agencies | Accepted |
