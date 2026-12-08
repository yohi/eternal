# Eternal Specification

Status: initial architecture contract; implementation and live verification are not yet established.

## 1. Scope

Eternal is an operator-owned configuration and infrastructure repository. It manages approved deployment composition, environment configuration, service version selection and operational lifecycle. Product implementations remain in their upstream repositories.

## 2. Invariants

- Product releases and deployment changes are independent. A deployment identifies an explicitly selected immutable artifact or full source commit; upstream release events must not trigger automatic rollout.
- Separate development, target environment and operator authorization. Environment identity and resource ownership must be unambiguous before applying changes.
- The canonical economic policy is [policies/cost-policy.yaml](policies/cost-policy.yaml). A deployment is ineligible if any required service can incur unapproved variable charges or if billing behavior cannot be established. Application quotas and alerts are defense in depth, not proof of a hard billing limit.
- Default to private access. Remote MCP exposure must preserve upstream security contracts and have explicit authentication, authorization and project isolation where required. A gateway must not bypass loopback-only or other upstream safety constraints.
- No source, memory, telemetry or derived data may be exported to an external provider without authorization for that data and destination.
- Runtime secrets and state are not stored in Git. Future deployment contracts must define state ownership, backup and recovery before managing persistent data.
- Mutating operations require explicit Owner approval for the environment, action and scope; no automatic paid fallback, deployment, or destructive recovery.

## 3. Initial target

ChronosGraph is the first candidate, not an approved live deployment. Its upstream Remote MCP implementation, project authorization and storage behavior must be established before exposing it. Nexus remains local-first, with optional cloud acceleration only where upstream correctness and data boundaries are preserved.

## 4. Acceptance boundary

This initial scaffold is complete when repository responsibilities, economic policy, agent constraints and the intended directory boundaries are documented. This is not evidence of a deployable stack, successful authentication, live cost control or runtime availability.
