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
    B -. future .-> N[Nexus remote interface]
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
| Runtime | One upstream-supported ChronosGraph container or equivalent verified CPython artifact; Compose is preferred if the upstream artifact supports it |
| Access | Private LAN HTTPS as the first candidate; an existing approved Tailscale network can be considered for off-LAN clients after eligibility verification |
| Authentication | Upstream-supported scoped client credentials with explicit project authorization; exact mechanism/client versions to be confirmed upstream, not invented here |
| Storage | Dedicated SQLite database on host-local persistent filesystem, graph enabled, in-memory cache; no shared network filesystem |
| Embedding | Local model, pinned identity and compatible dimension; no paid API or automatic external fallback |
| Ingestion | Selective explicit save/search; no turn-end bulk capture, URL ingestion or administrative/prune operations remotely in this pilot |
| Data | Synthetic, non-sensitive fixtures only; no source, personal memory or conversation-history transfer |
| Monitoring | Private readiness/liveness and bounded local metrics/logs; no external telemetry |
| Cost | Target zero additional cloud subscription or usage charges; existing hardware/electricity/domain costs are not assumed zero |
| Deferred | Cloudflare Tunnel, Neon, hosted compute, external telemetry, general-purpose gateway and multiple projects/tenants in production |

### Upstream evidence and blockers

The inspected ChronosGraph baseline is [master commit 6eaf561](https://github.com/yohi/chronos-graph/tree/6eaf561a36cb80d6b57d7d18a2ddfacb16abf70b), with [SPEC section 7.1.1](https://github.com/yohi/chronos-graph/blob/6eaf561a36cb80d6b57d7d18a2ddfacb16abf70b/SPEC.md) documenting stdio only and remote transport/authentication as future work. The [configuration reference](https://github.com/yohi/chronos-graph/blob/6eaf561a36cb80d6b57d7d18a2ddfacb16abf70b/docs/configuration.md) documents SQLite, local-model embedding, internal graph and in-memory cache. GitHub reports [v3.2.1](https://github.com/yohi/chronos-graph/releases/tag/v3.2.1) as the latest release at inspection; neither that release nor the inspected commit is selected as a remote deployment artifact.

- **Upstream readiness: BLOCKED.** Need a versioned, explicitly remote-capable artifact, actual Streamable HTTP and authentication/authorization contract, project identity independent of caller/server cwd, remote tool scope, startup/readiness, shutdown and persistence behavior. No proxy of stdio to manufacture readiness.
- **Artifact: UNSELECTED.** Pin a future eligible image digest or full source commit with provenance once upstream support exists. Exact runtime flags, local embedding model identity and compatible vector dimension must be confirmed against that artifact. The current setting names are evidence of configuration candidates only.
- **Host/access/client: UNVERIFIED.** The private LAN is a proposed topology, not a checked network. Owner must select the exact host, endpoint, TLS trust, allowed clients, credentials and authorized project. If off-LAN access is required, verify Tailscale or another proposed access mechanism against the same contract.
- **Cost and data: UNVERIFIED.** No new billable service is necessary in the proposed topology, but actual host, network, model acquisition, DNS/TLS and dependency costs/egress must be verified before provisioning. The runtime must not transmit memory or telemetry to external providers. Acquire dependencies/model assets only through approved destinations and without sending memory data.
- **Live validation: NOT_RUN.** No infrastructure, client configuration, secret, project or persistent volume was created.

### Pilot verification and decision

After upstream readiness and a separate Owner authorization, implement a service-specific deployment definition that satisfies the admission fields in [SPEC.md](../SPEC.md#32-deployment-admission). Use a disposable isolated fixture volume first.

| Check | Required observation before expanding usage |
| --- | --- |
| Startup and readiness | Exact artifact initializes storage/model and becomes ready; missing dependency or inaccessible volume does not report ready |
| Private access | Selected client versions complete the supported remote MCP handshake and tool call over verified TLS; direct backend, missing/invalid/revoked credential and unsafe Origin/Host are denied |
| Memory sharing | Client A saves a unique synthetic memory; client B in the same authorized project retrieves it; results remain valid after both client sessions end and service restart |
| Authorization | A second synthetic out-of-scope project and unknown project are rejected without creating or revealing data; caller-controlled project tags cannot grant access; disallowed tools and operations are denied |
| Resource and failure handling | Bounded concurrency/timeout and storage/model unavailability cause explicit failure or not-ready; no external/paid fallback or cross-project response |
| Recovery | Create an upstream-compatible consistent backup, restore into a separate isolated volume, verify the synthetic memory, and confirm prior artifact/schema compatibility or a documented restore requirement |
| Observability and cost | Operational logs and health contain no fixture payloads or credentials; effective egress rules and dependency/billing evidence support the no-variable-charge policy |

These are future acceptance tests, not executed results. If all prerequisites are eventually met, the Owner may approve a limited pilot. Failure of an authorization, data-isolation, persistence or billing gate prevents the affected live use; unrelated offline work can continue.

## Nexus integration

The upstream [Nexus v3.0.0 release](https://github.com/yohi/nexus/releases/tag/v3.0.0) includes the Managed Remote pilot. The upstream contract dependency of [Nexus #389](https://github.com/yohi/nexus/issues/389) is now fulfilled for that scope. Use the [versioned integration contract](https://github.com/yohi/nexus/blob/v3.0.0/docs/remote/eternal-integration-contract.md) rather than the earlier v2.12.0 proposal. The immutable release commit is `fc695323a1ad2e5dfe547d9dfeb1bd17f5d8a535`; actual artifact selection/availability and live admission remain unverified here.

The first Nexus pilot is one dedicated read-only clone at one separately Owner-approved commit, with independent derived index storage and scoped static Bearer credentials. The private access reference is Tailscale Serve to the separate loopback-only `serve-remote` command. Funnel and public ingress are excluded; the generic provider candidates below do not override the Nexus contract. A Global Manager or shared runtime optimization is not needed. See [SPEC §4.2](../SPEC.md#42-nexus) for Eternal's obligations and the upstream contract for exact runtime and filesystem requirements.

Operator-side verification includes the non-root execution identity, read-only tracked source and Git object store, writable private witness directory, commit-bound storage, local embedding, startup/readiness and denial paths, log retention and approved client secret headers. Verify billing and authorization before any live operation. [Nexus #392](https://github.com/yohi/nexus/issues/392) and [Eternal #2](https://github.com/yohi/eternal/issues/2) track the remaining work; neither is deployment authorization. ChronosGraph remains the first deployment candidate.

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

1. Owner decides whether to accept this common hosting contract and the bounded ChronosGraph pilot proposal.
2. If separately approved, establish upstream ChronosGraph remote capability and a versioned deployment interface in its own repository. Select the exact deployment target/artifact and close the relevant admission blockers before live provisioning.
3. Only after separate authorization, create and validate the minimal service-specific deployment in Eternal. Add Nexus when the released upstream contract and all applicable hosting admission checks are satisfied, with separate authorization.
4. Abstract shared infrastructure only when a concrete reuse need is demonstrated. No automatic migration of Scribe, OCTG, monitoring or AI Gateway projects.

This architecture task stops at step 1. It does not authorize implementation, configuration changes, exposure, secret creation, deployment, billing changes or further tasks. Related: [Eternal #2](https://github.com/yohi/eternal/issues/2).
