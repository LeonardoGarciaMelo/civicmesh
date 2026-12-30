# 0015. Management API: idempotency and cross-site requests

- **Status:** Accepted
- **Date:** 2026-12-30

## Context

trust-ca's management API (`/v1`) gets its first write endpoints. Rule 4 requires them to accept an `Idempotency-Key`.
ADR-0006 left CSRF protection enabled and its final form open.

## Decision

**Idempotency** follows the widespread pattern popularised by Stripe and described in the IETF draft *The
Idempotency-Key HTTP Header Field*:

- The key is stored with a hash of the request and the response, **in the same PostgreSQL transaction** as the change.
  A failed request stores nothing and can be retried. Records are kept for 24 hours, per caller.
- Same key, same request → the stored response. Same key, different request → `422`. A concurrent duplicate waits for
  the first one (on the primary key) and then gets its answer.
- **Responses containing a secret are not stored.** Repeating the creation of an enrollment token with the same key
  answers `409`: nothing is created twice, and the token cannot be shown again. Storing it would break ADR-0008, which
  keeps only its hash. AWS and GitHub likewise show new credentials only once.
- The header is optional.

**Cross-site requests.** Browsers attach client certificates automatically, so an operator's browser could be tricked
into sending a request from another site. Every current browser labels requests with `Sec-Fetch-Site`; a state-changing
request labelled as coming from another site is refused. Requests without the header do not come from a browser and need
no CSRF token.

## Consequences

- Command-line and service clients work without a CSRF token exchange; a future operator console served from another
  origin will need an explicit decision.
- An operator who loses the response with a new token creates another; the lost one expires unused after 4 hours.
