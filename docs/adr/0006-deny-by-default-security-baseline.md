# 0006. Deny-by-default security baseline

- **Status:** Accepted
- **Date:** 2026-11-27

## Context

Rule 2: every endpoint requires authentication and authorization, and an automated test proves it. The
classic failure is not a broken rule but a *missing* one — a new endpoint, an actuator endpoint or a
debug path that nobody remembered to protect.

## Options considered

1. **Allow by default, protect listed paths** — every forgotten path is open.
2. **`anyRequest().authenticated()`** — any authenticated caller reaches any endpoint, with no
   authorization decision.
3. **`anyRequest().denyAll()` with an explicit allow-list** — nothing is reachable until a rule opens it.

## Decision

Every service's `SecurityFilterChain` ends with **`anyRequest().denyAll()`**. Rules above it open specific
paths, each with an explicit authorization requirement. Until authentication exists (phases 1–2), the only
public paths are the health probes: `GET /actuator/health`, `/actuator/health/liveness` and
`/actuator/health/readiness`, with `show-details: never`. Only the health actuator endpoint is exposed over
HTTP at all.

Additional choices:

- Unknown paths return **401, not 404**: anonymous callers cannot discover which endpoints exist.
- Sessions are **stateless**; no form login, no HTTP Basic, no generated default user.
- **CSRF protection stays enabled** for now. It only matters for cookie-based browser sessions, which the APIs
  will not use; the decision to disable it will be taken together with the token-based authentication of
  phase 2, in its own ADR.
- 401 and 403 responses are RFC 9457 problem details (ADR-0005).

Each service has a `DenyByDefaultIT` that, over real HTTP, discovers **every registered MVC endpoint at
runtime** and asserts that an anonymous caller is refused. A new endpoint is therefore covered automatically.

## Consequences

- Opening an endpoint is a deliberate, reviewable change in the security configuration.
- The deny-by-default test fails if any endpoint becomes anonymously reachable — verified by temporarily
  replacing `denyAll()` with `permitAll()`, which makes the test fail.
- When a second service appears, the test logic moves to a shared test-support library.
