# Agent Instructions

## Scope

Read [SPEC.md](SPEC.md) and [policies/cost-policy.yaml](policies/cost-policy.yaml) before proposing infrastructure changes. Follow the [central documentation standard](https://github.com/yohi/.github/blob/master/docs/documentation-architecture.md). English is canonical; Japanese localization is limited to human-facing documents.

## Workflow

- Establish the requested objective, allowed changes, deliverables, completion and stop conditions. Keep changes proportional to the actual operational benefit.
- Use a feature or feat branch. Preserve existing work; never force-push, discard changes or merge without Owner authorization.
- Keep product functionality and schema migrations in the upstream product repository; do not implement them here to bypass upstream contracts.
- Prefer the smallest verifiable deployment increment. No mandatory Superpowers workflow, independent review loop, handoff or additional design document unless explicitly needed and authorized.
- Follow the [shared CI/CD adoption guide](https://github.com/yohi/.github/blob/master/docs/shared-ci-cd-adoption.md) for approved pinned sources, exact plan/diff and Owner approval before applying caller workflows. Do not silently install or activate CI, release or deployment automation.

## Safety and authorization

- Follow the cost policy. Unknown entitlement, billing behavior, authorization or data-export permission blocks the affected operation. Do not rely on alerts or estimates as hard billing caps.
- Never commit credentials, tokens, private keys, Terraform state or real secret-bearing environment files. Do not read or export secrets unnecessarily.
- No live cloud API, Terraform plan against live infrastructure, apply, destroy, service deployment, billing change, public exposure, credential rotation, state migration or data transfer without explicit scope-specific Owner authorization.
- Offline formatting, static validation and fixture tests are preferred. Report what was actually tested, what was not run, and unresolved risks; do not confuse static checks with live evidence.
- Stop at the requested deliverable and Owner decision. Do not automatically start another correction, review, deployment or migration.

## Current state

Deployment definitions for ChronosGraph (`deployments/chronos-graph`, Docker Compose), Nexus (`deployments/nexus`, systemd) and the stdlib-only `bin/eternalctl` exist. Remote ingress includes create-only Host preparation, logical/physical Host identity mapping, short-lived Owner-mediated Target Evidence and read-only Gateway Binding Plans; none is verified on a real Host. A read-only Evidence revalidation primitive exists, but no forwarding Apply path integrates it and no trusted isolated execution boundary is available; forwarding remains blocked. Verification is commit-specific in `docs/verification.md`. Nothing is deployed, no artifact is built and no live infrastructure is verified. Keep upstream contracts authoritative, never weaken fail-closed checks to make a validation pass, and do not create placeholder resources.
