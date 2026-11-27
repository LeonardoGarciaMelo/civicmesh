# 0003. One database per service

- **Status:** Accepted
- **Date:** 2026-11-27

## Context

The agencies of the fictional country are autonomous: the Revenue Service must not read the Civil
Registry's tables directly, it must ask through the secure bus — that is the whole point of the platform.
If services shared a database, any service could bypass the bus, its authorization and its audit trail with
a simple SQL join, and schemas would become coupled across teams.

## Options considered

1. **Shared database and schema** — simplest locally; destroys service autonomy and auditability.
2. **Shared server, one schema per service, one shared login** — logical separation that any service can
   still cross.
3. **One database and one owner role per service** — each service can only connect to its own data.
4. **One database server per service** — strongest isolation, heaviest to run locally.

## Decision

Each service owns exactly **one PostgreSQL database and one login role**, and no other service gets
credentials for it (option 3). Locally, all databases live on a single Postgres container for economy;
in production (phase 8) they may move to separate instances without code changes.

Schema changes are versioned with Flyway inside the owning service.

## Consequences

- Cross-service data access must go through APIs or events — no cross-database joins. Read models that
  combine data are built from events (CQRS, phase 5–6).
- Consistency across services requires the Outbox pattern and Sagas instead of distributed transactions.
- Local setup creates databases from `CIVICMESH_DATABASES` in `.env`
  (`infra/compose/postgres/init/01-create-service-databases.sh`).
