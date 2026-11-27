# 0001. Record architecture decisions

- **Status:** Accepted
- **Date:** 2026-11-27

## Context

CivicMesh will accumulate many non-obvious decisions (PKI layout, token formats, messaging guarantees).
Months later, nobody — including the author — remembers why a choice was made, and it either gets
re-debated or silently broken. The project is also a learning and portfolio piece: the reasoning is as
valuable as the code.

## Options considered

1. **No written record** — decisions live in commit messages and memory. Cheap, but the reasoning is lost.
2. **A wiki or external document** — drifts away from the code and is not reviewed with it.
3. **ADRs in the repository** — Markdown files in `docs/adr`, versioned and reviewed like code.

## Decision

Use ADRs in `docs/adr`, in a lightweight MADR format, one file per decision, numbered sequentially.
Accepted ADRs are never edited in substance; a changed decision gets a new ADR that supersedes the old one.

## Consequences

- Every architecture decision not already covered by `docs/SPEC.md` gets an ADR before or with its code.
- Reviewers can check a change against the decisions it relies on.
- Small cost per decision; trivial choices (naming a variable) do not need an ADR.
