# Architecture

Eternal is the operations layer for independently developed AI agent products. This document explains the target topology and the first pilot proposal. [SPEC.md](../SPEC.md) is the normative hosting contract; [cost-policy.yaml](../policies/cost-policy.yaml) remains the economic policy. No live deployment or provider selection is approved by this document.

## Responsibility split

| Layer | Responsibility |
| --- | --- |
| Product repositories | Application logic, remote interfaces, product authorization, storage adapters, migrations, artifacts and release lifecycle |
| Eternal | Approved deployment composition, artifact selection, private connectivity, identity infrastructure and operational configuration |
| dotfiles-ai | Client-side agent configuration and service connection settings |
| Monitoring and gateway products | Their own functionality; Eternal may manage selected deployments later |

## Target topology

```mermaid
flowchart TD
    A[Authorized MCP clients] --> B[Private HTTPS ingress]
    B --> C[ChronosGraph remote interface]
    B --> N[Nexus remote interface]
    C --> D[Service-owned local persistence]
    N --> W[Authorized workspace runtime]
    W --> I[Workspace-local source and index]
    E[Eternal deployment definitions] -. manage .-> B
    E -. manage .-> C
    E -. manage .-> N
```

The ingress is a conceptual connection boundary, not a requirement to build a common gateway. Separate approved service endpoints are sufficient. Product authorization remains upstream, even when ingress is shared. Eternal does not sit on the application request path by default.

## First pilot: ChronosGraph

Proposed, not approved for provisioning. Prefer one existing operator-owned Linux host, one service instance, one persistent local volume, one synthetic project and two authorized MCP client sessions. The objective is to show that clients can share memory across session termination and runtime restart without cloud persistence or paid embedding APIs.

| Component | Proposed minimal pilot |
| --- | --- |
| Environment | Isolated personal pilot, no production or company data, no migration of an existing memory store |
| Runtime | One container built from the selected immutable ChronosGraph source and upstream Dockerfile; Compose using the upstream reference as a starting point |
| Access | Loopback publish behind Tailscale Serve HTTPS on the existing tailnet (implemented; plan eligibility, ACL and exposure still require Owner evidence and approval). Private LAN HTTPS remains an unimplemented alternative |
| Authentication | Upstream static scoped Bearer credentials, one project per credential; OpenCode 2.4.2 is the first client candidate |
| Storage | Dedicated SQLite database on host-local persistent filesystem, graph enabled, in-memory cache; no shared network filesystem |
| Embedding | Upstream pinned local ruri-v3-310m, 768 dimensions; offline runtime, no paid API or external fallback |
| Ingestion | Selective explicit save/search; no turn-end bulk capture, URL ingestion or administrative/prune operations remotely in this pilot |
| Data | Synthetic, non-sensitive fixtures only; no source, personal memory or conversation-history transfer |
| Monitoring | Private readiness/liveness and bounded local metrics/logs; no external telemetry |
| Cost | Target zero additional cloud subscription or usage charges; existing hardware/electricity/domain costs are not assumed zero |
| Deferred | Cloudflare Tunnel, Neon, hosted compute, external telemetry, general-purpose gateway and multiple projects/tenants in production |

### Upstream evidence and blockers

[ChronosGraph v3.3.0](https://github.com/yohi/chronos-graph/releases/tag/v3.3.0) delivered the remote pilot in [PR #387](https://github.com/yohi/chronos-graph/pull/387); [Issue #386](https://github.com/yohi/chronos-graph/issues/386) is closed. [v3.3.1](https://github.com/yohi/chronos-graph/releases/tag/v3.3.1) (commit `6f9ed86f2b157e8cfb86287934b458a36624f26f`) updates the documentation. Use its [remote MCP contract](https://github.com/yohi/chronos-graph/blob/v3.3.1/docs/remote-mcp.md), including the [verification record](https://github.com/yohi/chronos-graph/blob/v3.3.1/docs/remote-mcp.md#12-verification-record), and [reference container composition](https://github.com/yohi/chronos-graph/blob/v3.3.1/docker/remote/compose.example.yml). These are upstream evidence and inputs, not an Eternal deployment definition.

- **Upstream capability: RELEASED.** The original pilot records Stage A (SDK), Stage B (application/container integration), and Stage C (actual OpenCode 2.4.2) as passed. Two independent client sessions using distinct credentials shared synthetic memory after session termination and server restart. Offline container execution, credential revocation, backup and isolated restore are recorded. The record is not a new run against every release; Claude Code remains NOT_RUN. The latest v3.3.1 commit has successful build/publish and CodeQL checks but a failed [SonarCloud Scan step](https://github.com/yohi/chronos-graph/actions/runs/48502036049); do not claim fully green CI. Its exact failure cause is unverified here.
- **Artifact: CANDIDATE_IDENTIFIED, NOT_ADMITTED.** v3.3.1 is the proposed source baseline. Pin the full commit, base digest, locked dependencies and model revision per upstream, record the built image digest and verify provenance. Upstream pilot measured 10.4 GB expanded / 3.5 GB content, so confirm disk capacity and resource limits. No registry-published remote image is assumed.
- **Host/access/client: UNVERIFIED.** Select exact host, private endpoint, TLS trust, Host/Origin allowlists, local volume permissions (UID/GID 10001), dedicated credentials directory and authorized synthetic project. Validate selected client headers and configuration (OpenCode 2.4.2 `mcp.servers`, `protocol: "legacy"`, `oauth: false` per upstream). The implemented ingress is Tailscale Serve to the loopback port; its plan eligibility, ACL and Host header behaviour are unverified.
- **Cost/security/data: UNVERIFIED.** Verify host capacity, billing terms, approved build/model download destinations, runtime no-egress enforcement, secret handling and bounded sanitized logs. Review the documented SDK advisory mitigations, possible late-created library logger bypass, non-idempotent save timeouts and forced termination limits. Keep this pilot synthetic-only; real-data admission requires separate authorization and evidence.
- **Eternal deployment definition: IMPLEMENTED, OFFLINE-VERIFIED.** [deployments/chronos-graph](../deployments/chronos-graph/) and `bin/eternalctl` implement the Compose deployment, preflight, admission, credentials, backup/restore, upgrade/rollback, egress guard and ingress checks ([runbook](operations/chronos-graph.md), [verification record](verification.md)).
- **Eternal Stage D: NOT_RUN.** No artifact has been built and no infrastructure, client configuration, credential, project or persistent volume has been created.

### Pilot verification and decision

The service-specific deployment definition now exists ([SPEC §5](../SPEC.md#5-deployment-implementation)). After separate Owner authorization for the exact host and actions, follow the [runbook](operations/chronos-graph.md) with a disposable isolated fixture volume first.

| Check | Required observation before expanding usage |
| --- | --- |
| Startup and readiness | Exact artifact initializes storage/model and becomes ready; missing dependency or inaccessible volume does not report ready |
| Private access | Selected client versions complete the supported remote MCP handshake and tool call over verified TLS; direct backend, missing/invalid/revoked credential and unsafe Origin/Host are denied |
| Memory sharing | Client A saves a unique synthetic memory; client B in the same authorized project retrieves it; results remain valid after both client sessions end and service restart |
| Authorization | A second synthetic out-of-scope project and unknown project are rejected without creating or revealing data; caller-controlled project tags cannot grant access; disallowed tools and operations are denied |
| Resource and failure handling | Bounded concurrency/timeout and storage/model unavailability cause explicit failure or not-ready; no external/paid fallback or cross-project response |
| Recovery | Create an upstream-compatible consistent backup, restore into a separate isolated volume, verify the synthetic memory, and confirm prior artifact/schema compatibility or a documented restore requirement |
| Observability and cost | Operational logs and health contain no fixture payloads or credentials; effective egress rules and dependency/billing evidence support the no-variable-charge policy |

These are Eternal environment acceptance tests, not new executed results; upstream observations do not substitute for them. A bounded synthetic pilot requires explicit authorization for its exact environment and actions. Expansion to real-data use requires a separate decision after the applicable evidence is established. Failure of an authorization, data-isolation, persistence or billing gate prevents the affected live use; unrelated offline work can continue.

## Nexus integration

The upstream [Nexus v3.0.0 release](https://github.com/yohi/nexus/releases/tag/v3.0.0) includes the Managed Remote pilot. The upstream contract dependency of [Nexus #389](https://github.com/yohi/nexus/issues/389) is now fulfilled for that scope. Use the [versioned integration contract](https://github.com/yohi/nexus/blob/v3.0.0/docs/remote/eternal-integration-contract.md) rather than the earlier v2.12.0 proposal. The immutable release commit is `fc695323a1ad2e5dfe547d9dfeb1bd17f5d8a535`; the [publication workflow](https://github.com/yohi/nexus/actions/runs/48481929932) completed successfully, including GitHub Packages publication. Actual artifact installation, selection and live admission remain unverified here.

The first Nexus pilot is one dedicated read-only clone at one separately Owner-approved commit, with independent derived index storage and scoped static Bearer credentials. The private access reference is Tailscale Serve to the separate loopback-only `serve-remote` command. Funnel and public ingress are excluded; the generic provider candidates below do not override the Nexus contract. A Global Manager or shared runtime optimization is not needed. See [SPEC §4.2](../SPEC.md#42-nexus) for Eternal's obligations and the upstream contract for exact runtime and filesystem requirements.

Eternal implements this as a hardened systemd unit ([deployments/nexus](../deployments/nexus/), [runbook](operations/nexus.md)) because the loopback-only listener, passwd-HOME coordination root and read-only clone with a writable witness map directly to host systemd controls. Operator-side verification includes the non-root execution identity, read-only tracked source and Git object store, writable private witness directory, commit-bound storage, local embedding, startup/readiness and denial paths, log retention and approved client secret headers. Verify billing and authorization before any live operation. [Nexus #392](https://github.com/yohi/nexus/issues/392) and [Eternal #2](https://github.com/yohi/eternal/issues/2) track the remaining work; neither is deployment authorization. ChronosGraph remains the first deployment candidate.

## Provider choices

| Option | Decision at this stage |
| --- | --- |
| Self-hosted compute + local persistence | Preferred candidate; exact capacity, permissions, filesystem, ownership and costs not checked |
| Private LAN HTTPS | Preferred initial access candidate; no external service assumed; TLS trust and isolation still need confirmation |
| Tailscale | Optional private connectivity; actual plan, approved access policy and eligibility not verified |
| Cloudflare Free / Tunnel | Optional later; actual entitlement, identity/client compatibility, data destinations and billing not verified |
| Neon Free | Optional later; actual free-tier behavior and upstream database compatibility not verified |
| Paid or variable-billed cloud services | Not admitted under the current policy unless the canonical policy is separately changed where necessary; fixed-price alternatives need separate approval |

Do not create new subscriptions or cloud resources to settle architecture questions. The first pilot does not require any new external cloud product. Actual provider eligibility must be recorded before provisioning an adopted provider; unknown terms deny that operation.

## Incremental adoption and stop point

1. The common hosting contract is merged; both upstream remote pilots and versioned deployment interfaces are released. Accept the refreshed integration status without treating it as deployment approval.
2. Deployment definitions for both services are implemented; selected offline checks are recorded for Issue #2. Broad verification is not established. Next, the Owner selects the exact target host, approves artifact build destinations and records billing evidence before any live provisioning.
3. With separate environment-specific authorization, run the bounded synthetic ChronosGraph pilot and record the results. Then integrate Nexus against its released contract and [#392](https://github.com/yohi/nexus/issues/392) pre-rollout conditions, with separate authorization.
4. Abstract shared infrastructure only when a concrete reuse need is demonstrated. No automatic migration of Scribe, OCTG, monitoring or AI Gateway projects.

This implementation stops at the Owner decision. It does not authorize artifact builds, configuration changes on any host, exposure, secret creation, live deployment, billing changes or further tasks. Related: [Eternal #2](https://github.com/yohi/eternal/issues/2).
