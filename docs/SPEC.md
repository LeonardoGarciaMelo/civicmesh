# CivicMesh — Specification

CivicMesh is a digital-government infrastructure platform for **a fictional country**.
Its architecture is inspired by **Estonia's X-Road**, the open-source national data-exchange layer, and is
built only from public standards and documentation. It is not affiliated with any real government system.

It is a learning and portfolio project. Every name, organization and dataset in it is fictional.

## 1. Capabilities

### 1.1 Trust — public key infrastructure
- Own certificate authority: an **offline root CA** and an **issuing CA**.
- Agency onboarding through **CSR** (certificate signing request).
- **Short-lived certificates** with automatic renewal.
- Revocation published through **CRL** and **OCSP**.

### 1.2 Citizen digital identity
- **OpenID Connect** provider with **PKCE**.
- **MFA** with TOTP.
- Levels of assurance: `LOW`, `SUBSTANTIAL`, `HIGH`.
- **Step-up authentication** when an operation requires a higher level.

### 1.3 Secure inter-agency bus
- A **security server** in front of each agency.
- **mTLS** between security servers.
- **Signed messages (JWS)** with **timestamps**.
- Audit log written on **both sides** of every exchange.

### 1.4 Immutable audit and transparency
- Append-only audit log backed by a **Merkle tree**.
- A citizen dashboard showing **who accessed their data and why**.

### 1.5 Authorization
- **RBAC** — roles of civil servants.
- **ABAC** — organizational unit, time of day, login assurance level.
- **ReBAC** — powers of attorney, parents acting for children (via **OpenFGA**).
- Citizen **consent**.
- **Segregation of duties**.
- Audited **emergency access** (break-glass).
- All decisions are made by a **central policy service**.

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
| Persistence | PostgreSQL (**one database per service**), Flyway |
| Messaging | Kafka, RabbitMQ |
| Cache | Redis |
| Relationship authorization | OpenFGA |
| Resilience | Resilience4j |
| Front-end | TypeScript, React, Vite |
| Tests | JUnit 5, Testcontainers, Pact, k6 |
| Infrastructure | Docker Compose → Kubernetes (k3s), Helm, ArgoCD, OpenBao |
| Observability | OpenTelemetry, Prometheus, Grafana, Loki |
| CI/CD and supply chain | GitHub Actions, CodeQL, Trivy, SBOM, cosign-signed images |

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
| 1 | Trust | CA, onboarding, mTLS between two agencies, revocation |
| 2 | Identity | OIDC, MFA, levels of assurance, step-up |
| 3 | Bus | Signed messages, audit, Merkle log, token exchange |
| 4 | Authorization | RBAC, ABAC, ReBAC, consent, emergency access |
| 5 | Events | Kafka, Outbox, queues with DLQ, transparency dashboard |
| 6 | Full service | "Open a company" with Saga and Event Sourcing |
| 7 | Documents | PDF signing and timestamping |
| 8 | Production | Kubernetes, GitOps, observability, SLOs, load, chaos, supply chain |
