# 0002. Maven multi-module monorepo

- **Status:** Accepted
- **Date:** 2026-11-27

## Context

CivicMesh will have several services (trust CA, identity provider, security servers, agencies, policy
service), shared libraries, React portals and infrastructure code. They evolve together — a change to the
error catalog or the message envelope touches many modules at once. There is a single developer.

## Options considered

1. **One repository per service (polyrepo)** — strong isolation, but cross-cutting changes need many
   coordinated PRs and library releases. Heavy for one person.
2. **Monorepo, Maven multi-module** — one build, atomic cross-module changes, one CI pipeline.
3. **Monorepo with Gradle** — same benefits; the stack already chose Maven.

For the parent POM, two sub-options:

- **a. Import the Spring Boot BOM** (`spring-boot-dependencies`, scope `import`) — gives dependency versions
  only; every plugin version and configuration must be maintained by hand.
- **b. Inherit `spring-boot-starter-parent`** — gives dependency versions *and* plugin management
  (compiler `-parameters`, Surefire/Failsafe wiring, resource filtering, repackaging).

## Decision

Use a Maven multi-module monorepo with a root parent POM (`org.civicmesh:civicmesh-parent`) that
**inherits `spring-boot-starter-parent`** (option b). Layout:

```
libs/       shared libraries (no main class)
services/   deployable Spring Boot services
portals/    React front-ends (built by their own toolchain)
infra/      Docker Compose, later Kubernetes/Helm
docs/       specification and ADRs
```

The build is always run through the Maven Wrapper (`./mvnw`), pinned to a specific Maven version with a
checksum. The parent enforces Java 25+, Maven 3.9+, dependency convergence and formatting (Spotless with
palantir-java-format). Unit tests are `*Test` (Surefire); integration tests are `*IT` (Failsafe).

## Consequences

- Upgrading Spring Boot is a one-line change in the root POM.
- Every module is a Spring Boot module. If a module ever needs a different parent, it must be revisited.
- Internal library versions are managed in the root `dependencyManagement`; modules declare them without
  a version.
- Services can still be built and deployed independently (`./mvnw -pl services/trust-ca -am package`).

## Amendments

- **2026-12-01:** added `tools/` to the layout, for operator command-line tools that are neither deployable
  services nor libraries (first: `tools/ca-cli`, the offline CA tool of ADR-0007).
