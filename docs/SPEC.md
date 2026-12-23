# CivicMesh — Specification

CivicMesh is a digital-government infrastructure platform for **a fictional country**.
Its architecture is inspired by **Estonia's X-Road**, the open-source national data-exchange layer, and is
built only from public standards and documentation. It is not affiliated with any real government system.

It is a learning and portfolio project. Every name, organization and dataset in it is fictional.

**Guiding principle — mirror industry practice.** CivicMesh uses the standards and off-the-shelf tools a real
organisation would use (RFC protocols, Keycloak, OPA, HSMs through PKCS #11, ...). Where it deliberately builds
something a real deployment would buy, it says so and keeps the component replaceable (see ADR-0012).

## 1. Capabilities

### 1.1 Trust — public key infrastructure
- Own certificate authority, **trust-ca**: an **offline root CA** and an **issuing CA**. Built as a learning
  instrument; a real deployment would run EJBCA, and trust-ca stays replaceable by it (ADR-0012).
- CA private keys held in **HSM tokens through PKCS #11** — SoftHSM2 in development (ADR-0013).
- Agency onboarding and renewal through **EST** (RFC 7030) with **CSRs** (ADR-0011).
- **Short-lived certificates** with automatic renewal.
- Revocation published through **CRL** and **OCSP**.

### 1.2 Citizen digital identity
- **Keycloak** as the OpenID Connect provider — not a home-grown one — with **PKCE** for the portals.
- Civil servants come from an **LDAP directory** (OpenLDAP) federated into Keycloak, as in real administrations.
- **MFA** with TOTP.
- Levels of assurance: `LOW`, `SUBSTANTIAL`, `HIGH`, carried as OIDC `acr` values.
- **Step-up authentication** when an operation requires a higher level.
- Services are OAuth 2.0 resource servers and clients (Spring Security).

### 1.3 Secure inter-agency bus
- A **security server** in front of each agency.
- **mTLS** between security servers.
- **Signed messages (JWS)** with **timestamps**.
- Audit log written on **both sides** of every exchange.

### 1.4 Immutable audit and transparency
- Append-only audit log backed by a **Merkle tree**. Whether to build it or use an established transparency-log
  implementation (such as Tessera, the successor of Trillian behind Certificate Transparency) is decided in phase 3.
- A citizen dashboard showing **who accessed their data and why**.

### 1.5 Authorization
- **RBAC** — roles of civil servants.
- **ABAC** — organizational unit, time of day, login assurance level.
- **ReBAC** — powers of attorney, parents acting for children (via **OpenFGA**).
- Citizen **consent**.
- **Segregation of duties**.
- Audited **emergency access** (break-glass).
- All decisions are made by a **central policy service** that orchestrates **OPA** (Open Policy Agent, for RBAC and
  ABAC policies written in Rego) and **OpenFGA** (for relationships), rather than a home-grown policy engine.

### 1.6 Events and queues
- **Kafka** for domain events (e.g. "citizen changed address" reaches every agency).
- **RabbitMQ** for work queues with retry and **DLQ**.
- **Transactional Outbox**, **idempotent consumers**.
- **Saga** with compensation (e.g. "open a company" across several agencies).
- **Event Sourcing** and **CQRS**.

### 1.7 Documents
- Digital signature of **PDF** documents, verifiable **offline**.
- Trusted timestamps.

### 1.8 Fictional agencies
| Agency | Role |
|---|---|
| Civil Registry | Births, names, addresses, family relations |
| Traffic Department | Driver licences, vehicles |
| Revenue Service | Tax identity and obligations |
| Business Registry | Company registration |
| Private insurer | Accesses citizen data **only with consent** |

### 1.9 Portals (TypeScript + React + Vite)
- Citizen portal.
- Agency back-office.
- Administration console.

## 2. Technology stack

| Area | Choice |
|---|---|
| Language / runtime | Java 25 |
| Framework | Spring Boot 4.2, Spring Security |
| Build | Maven multi-module (monorepo) |
| Crypto | BouncyCastle, Nimbus JOSE + JWT |
| Key protection | PKCS #11 — SoftHSM2 in development and CI, a hardware or cloud HSM in production |
| Certificate enrollment | EST (RFC 7030) |
| Identity | Keycloak (OpenID Connect), OpenLDAP |
| Persistence | PostgreSQL (**one database per service**), Flyway |
| Messaging | Kafka, RabbitMQ |
| Cache | Redis |
| Authorization | OPA (RBAC/ABAC), OpenFGA (ReBAC) |
| Resilience | Resilience4j |
| Front-end | TypeScript, React, Vite |
| Tests | JUnit 5, Testcontainers, Pact, k6 |
| Infrastructure | Docker Compose → Kubernetes (k3s), Helm, ArgoCD, OpenBao |
| Observability | OpenTelemetry, Prometheus, Grafana, Loki |
| CI/CD and supply chain | GitHub Actions, CodeQL, Trivy, SBOM, cosign-signed images |
| Artifact repository | Sonatype Nexus Repository, as a Maven Central proxy and host for internal libraries (phase 8) |

## 3. Non-negotiable rules

1. **Everything is fictional.** No real government name, logo or system. Only public standards and documentation.
2. **Deny by default.** Every endpoint requires authentication and authorization, and an automated test proves it.
3. **No dual writes.** Events are always published through a Transactional Outbox.
4. **Idempotency.** Every write accepts an `Idempotency-Key`; every consumer is idempotent.
5. **Concurrency safety.** Read-then-write on shared state uses a lock or optimistic versioning, covered by a concurrency test.
6. **No secrets in the repository** — no keys, certificates or passwords.
7. **No personal data in logs.**
8. **Real tests only** — no placeholder tests. A phase is done only when CI is green.
9. **Conventions:** errors follow **RFC 9457**, APIs are versioned under `/v1`, decisions are recorded as ADRs in `docs/adr`.

## 4. Phases

| # | Phase | Scope |
|---|---|---|
| 0 | Foundation | Monorepo, CI, Docker Compose, ADRs, README |
| 1 | Trust | CA with HSM-held keys, EST onboarding, mTLS between two agencies, revocation |
| 2 | Identity | Keycloak + OpenLDAP, OIDC, MFA, levels of assurance, step-up |
| 3 | Bus | Signed messages, audit, Merkle log, token exchange |
| 4 | Authorization | OPA + OpenFGA: RBAC, ABAC, ReBAC, consent, emergency access |
| 5 | Events | Kafka, Outbox, queues with DLQ, transparency dashboard |
| 6 | Full service | "Open a company" with Saga and Event Sourcing |
| 7 | Documents | PDF signing and timestamping |
| 8 | Production | Kubernetes, GitOps, observability, SLOs, load, chaos, supply chain, artifact repository (Nexus), trust-ca replaced by EJBCA |
