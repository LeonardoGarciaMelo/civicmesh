# 0005. RFC 9457 errors on Spring's native ProblemDetail

- **Status:** Accepted
- **Date:** 2026-11-27

## Context

Rule 9 requires every error to follow RFC 9457 (Problem Details for HTTP APIs). Many services, written at
different times, must produce the same shape and the same error identifiers, so clients (portals, other
agencies) can branch on them reliably.

Spring Framework already implements RFC 9457: `ProblemDetail`, `ErrorResponse`/`ErrorResponseException`,
and `ResponseEntityExceptionHandler`, which converts framework exceptions into problem details. Its default
`type` is `about:blank` (Spring Framework 7 leaves the field `null`, which RFC 9457 defines as the same thing).

## Options considered

1. **Implement RFC 9457 ourselves** — full control, but duplicates a well-tested framework feature.
2. **Use Spring's support as-is in each service** — no shared catalog; every service invents its own type
   URIs and wires security errors differently.
3. **Thin shared library on top of Spring's support** — a catalog of type URIs plus shared defaults.

## Decision

Use Spring's native `ProblemDetail` support, extended by a thin library, `libs/problem-details`, which only:

- defines the **catalog** of problem types (`ProblemType`, `CommonProblemType`), with stable URIs under
  `https://problems.civicmesh.example/<slug>`; services add domain types by implementing `ProblemType`;
- provides `ProblemException` (an `ErrorResponseException` carrying a `ProblemType`);
- replaces `about:blank` with catalog URIs for framework exceptions, and adds a per-field `errors` list
  to validation failures;
- turns unexpected exceptions into an opaque 500 (no internal message in the response);
- renders Spring Security 401/403 as problem details, through `ProblemDetailsSecurityHandlers`, which
  bridges the security filter chain to MVC's exception resolution.

It is activated by Spring Boot auto-configuration; services only add the dependency.

## Consequences

- A problem type's slug is a public contract: renaming it breaks clients.
- `detail` and the `errors` list are returned to clients and may be logged, so they must never contain
  personal data — validation errors carry messages only, never rejected values (rule 7).
- The catch-all 500 handler logs the exception with its stack trace; exception messages must therefore
  also avoid personal data.
