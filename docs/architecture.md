# Architecture

Eternal is the operations layer for independently developed AI agent products. The initial repository contains only design boundaries, not running infrastructure. See [SPEC.md](../SPEC.md) for normative invariants.

## Responsibility split

| Layer | Responsibility |
| --- | --- |
| Product repositories | Application logic, tool contracts, storage adapters, migrations, build artifacts and release lifecycle |
| Eternal | Environment composition, deployment versions, infrastructure resources and operator-side configuration |
| dotfiles-ai | Client-side agent configuration and service connection settings |
| Monitoring and gateway products | Their own functionality; Eternal may manage selected deployments later |

## Target topology

```mermaid
flowchart TD
    A[AI agent clients] --> B[Approved private access]
    B --> C[Self-hosted service runtime]
    C --> D[Local persistence]
    C -. optional .-> E[Approved cloud persistence]
    F[Eternal deployment definitions] -. manage .-> B
    F -. manage .-> C
    F -. manage .-> E
```

The initial direction is Docker Compose for self-hosted deployments, Terraform for infrastructure where useful, Tailscale or Cloudflare Tunnel for approved connectivity, and local storage or Neon Free as a candidate for persistence. No provider has been selected for an actual deployment. Cloudflare and Neon eligibility must be checked against the [cost policy](../policies/cost-policy.yaml) and data authorization.

## Incremental adoption

Start with one useful service: ChronosGraph. Establish its upstream readiness, select a minimal environment, and verify actual access and persistence after separately authorized deployment. Add abstractions or additional services only when there is a concrete reuse requirement.

Nexus, Scribe, OCTG, existing monitoring and AI Gateway projects are potential future consumers. No migration or consolidation of those repositories is assumed.
