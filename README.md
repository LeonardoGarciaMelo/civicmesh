# CivicMesh

[![CI](https://github.com/LeonardoGarciaMelo/civicmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/LeonardoGarciaMelo/civicmesh/actions/workflows/ci.yml)
[![CodeQL](https://github.com/LeonardoGarciaMelo/civicmesh/actions/workflows/codeql.yml/badge.svg)](https://github.com/LeonardoGarciaMelo/civicmesh/actions/workflows/codeql.yml)

**Digital-government infrastructure for a fictional country** — a learning and portfolio project.

CivicMesh lets the government agencies of a fictional country exchange data securely, while citizens stay
in control of their own data. It is inspired by **Estonia's [X-Road](https://x-road.global/)**, the open-source
data-exchange layer behind that country's digital government, and is built only from public standards and
documentation.

> CivicMesh is an independent learning project. It is not affiliated with, endorsed by, or a copy of any
> real government system. Every name, organization and dataset in it is fictional
> ([ADR-0004](docs/adr/0004-fictional-country-and-agencies.md)).

### In plain words

When you move house today, you tell the traffic department, the tax office and the health clinic — each one
separately. With CivicMesh you tell one agency once, and every agency that needs to know is informed.
No agency can pretend to be another, because each one has its own digital identity (a certificate). Every
access is recorded, so in the citizen portal you can see entries such as *"the Traffic Department read your
address on 3 March, to renew your driving licence"*.

## What it will do

- **Trust** — a certificate authority (offline root + issuing CA) with keys held in HSM tokens through PKCS #11,
  agency onboarding and renewal over EST (RFC 7030), short-lived certificates, revocation via CRL and OCSP.
- **Identity** — Keycloak as the OpenID Connect provider, civil servants from an LDAP directory, TOTP MFA,
  levels of assurance and step-up.
- **Secure bus** — a security server in front of each agency: mTLS, signed messages (JWS), timestamps
  and audit on both sides.
- **Transparency** — a Merkle-tree audit log, and a dashboard where citizens see who accessed their data and why.
- **Authorization** — OPA and OpenFGA: RBAC, ABAC, ReBAC, consent, segregation of duties and audited emergency access.
- **Events** — Kafka, RabbitMQ with DLQ, Transactional Outbox, idempotent consumers, Sagas, Event Sourcing and CQRS.
- **Documents** — PDF signatures verifiable offline.

The full specification is in [docs/SPEC.md](docs/SPEC.md).

## Standards and off-the-shelf tools first

CivicMesh uses what a real organisation would use: RFC protocols (EST, OCSP, OpenID Connect), Keycloak, OPA,
PKCS #11 HSMs. One component is deliberately built instead of bought:

> **Why build a certificate authority?** A real deployment would run **EJBCA**, the open-source CA widely used by
> governments. CivicMesh builds its own, *trust-ca*, to understand public key infrastructure from the inside — and
> keeps it replaceable: it speaks only standard protocols (EST, CRL, OCSP), keeps its keys behind PKCS #11 like an
> HSM-backed product, and is verified against OpenSSL. Phase 8 swaps it for EJBCA to prove it.
> See [ADR-0012](docs/adr/0012-build-vs-buy-certificate-authority.md).

## Target architecture

```mermaid
flowchart LR
    citizen([Citizen]) --> portal[Citizen portal]
    portal --> idp[Identity provider<br/>OIDC + MFA]
    portal --> ssA

    subgraph AgencyA[Agency A]
        ssA[Security server] --> svcA[Agency service]
    end
    subgraph AgencyB[Agency B]
        ssB[Security server] --> svcB[Agency service]
    end

    ssA <== "mTLS + signed messages" ==> ssB
    ca[Trust CA] -. certificates .-> ssA & ssB
    ssA & ssB --> audit[(Merkle audit log)]
    ssA & ssB --> policy[Policy service]
```

## Status

| Phase | Scope | Status |
|---|---|---|
| 0 | Foundation: monorepo, CI, Docker Compose, ADRs | ✅ Done |
| 1 | Trust: CA, onboarding, mTLS, revocation | 🚧 In progress |
| 2 | Identity: OIDC, MFA, levels of assurance, step-up | |
| 3 | Bus: signed messages, audit, Merkle log, token exchange | |
| 4 | Authorization: RBAC, ABAC, ReBAC, consent, emergency access | |
| 5 | Events: Kafka, Outbox, DLQ, transparency dashboard | |
| 6 | Full service: "open a company" with Saga and Event Sourcing | |
| 7 | Documents: PDF signing and timestamping | |
| 8 | Production: Kubernetes, GitOps, observability, SLOs, load, chaos, supply chain | |

## Repository layout

```
libs/problem-details/      RFC 9457 error catalog and shared error handling
libs/pki/                  certificate profile: keys, serial numbers, certificate building
services/trust-ca/         certificate authority service (how to onboard an agency: services/trust-ca/README.md)
services/security-server/  an agency's door to the other agencies, over mutual TLS
tools/ca-cli/              offline CA tool for key ceremonies (root CA)
infra/compose/             local Docker Compose stack
docs/adr/                  architecture decision records
docs/SPEC.md               product specification
```

## Getting started

**Requirements:** Java 25, Docker, and SoftHSM2 — the development stand-in for the HSM that holds the CA keys
(`sudo pacman -S softhsm` or `sudo apt install softhsm2`). Maven is *not* required — the wrapper (`./mvnw`)
downloads the pinned version and verifies its checksum.

```bash
# Build and run all tests (unit + integration), formatting and dependency checks
./mvnw verify

# Fix formatting
./mvnw spotless:apply

# Local infrastructure (PostgreSQL with one database per service)
cp .env.example .env          # then edit the passwords
docker compose up -d          # from the repository root: reads .env automatically

# Run the trust CA. HTTPS only, with a certificate from its own CA:
#   curl --cacert ~/.civicmesh/ca/root-ca.crt https://localhost:8443/actuator/health
# It needs the database above and an issuing CA: run the key ceremony in tools/ca-cli/README.md once, then
# set SOFTHSM2_CONF, TRUST_CA_HSM_SLOT and TRUST_CA_HSM_PIN in .env. Flyway creates the tables on startup.
set -a && source .env && set +a   # export the variables of .env into this shell
./mvnw -pl services/trust-ca -am spring-boot:run
```

## Engineering rules

1. Everything fictional — no real government names, logos or systems.
2. Deny by default — every endpoint requires authentication and authorization, proven by a test.
3. No dual writes — events only through a Transactional Outbox.
4. Every write accepts an `Idempotency-Key`; every consumer is idempotent.
5. Read-then-write on shared state uses locking or optimistic versioning, with a concurrency test.
6. No secrets, keys or certificates in the repository.
7. No personal data in logs.
8. Real tests only; a phase ends with green CI.
9. RFC 9457 errors, `/v1` APIs, decisions recorded as [ADRs](docs/adr/).

## Tech stack

Java 25 · Spring Boot 4.2 · Spring Security · BouncyCastle · Nimbus JOSE · PostgreSQL · Flyway · Kafka ·
RabbitMQ · Redis · OpenFGA · Resilience4j · React + TypeScript + Vite · JUnit 5 · Testcontainers · Pact ·
k6 · Docker Compose · Kubernetes (k3s) · Helm · ArgoCD · OpenBao · OpenTelemetry · Prometheus · Grafana ·
Loki · GitHub Actions · CodeQL · Trivy · cosign
