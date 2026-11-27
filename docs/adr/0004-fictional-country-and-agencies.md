# 0004. Fictional country and agencies

- **Status:** Accepted
- **Date:** 2026-11-27

## Context

CivicMesh models government infrastructure: citizen identity, certificates, inter-agency data exchange.
Using real government names, logos, domains or systems could mislead people into thinking the project is
official, could be mistaken for a phishing kit, and could create legal problems. Real personal data must
never appear either.

## Options considered

1. **Model a real country** — more concrete, but misleading and risky.
2. **Invent a named country** — adds flavour, but a name invites branding, flags and lore that add nothing
   technical.
3. **"A fictional country", unnamed** — neutral and impossible to confuse with a real one.

## Decision

The platform serves **"a fictional country"**, with no name. Agencies have generic functional names only:
Civil Registry, Traffic Department, Revenue Service, Business Registry, and a private insurer.

- Domains use reserved names only (RFC 2606 / RFC 6761): `*.example`, `*.test`, `localhost`.
  Error type URIs live under `https://problems.civicmesh.example/`.
- Identifiers (citizen IDs, company IDs) use invented formats that do not match any real national scheme.
- All test and demo data is synthetic.
- Architecture follows public standards and publicly documented designs (e.g. RFCs, the open-source
  X-Road documentation) without copying any real deployment's names or branding.

## Consequences

- Certificates issued by the CivicMesh CA use the `.example` / `.test` namespaces.
- Reviews must reject real names, logos, domains or data in code, fixtures and screenshots.
