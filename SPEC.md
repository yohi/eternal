# Eternal Specification

Status: hosting architecture contract with offline-verified deployment definitions for ChronosGraph and Nexus (§5). No service is deployed; live verification is not established.

## 1. Scope

Eternal is an operator-owned configuration and infrastructure repository. It manages approved deployment composition, environment configuration, service version selection and operational lifecycle. Product implementations remain in their upstream repositories. Eternal is not a universal MCP gateway or application authorization service.

## 2. Invariants

- Product releases and deployment changes are independent. A deployment identifies an explicitly selected immutable artifact or full source commit; upstream release events must not trigger automatic rollout.
- Separate development, target environment and operator authorization. Environment identity and resource ownership must be unambiguous before applying changes.
- The canonical economic policy is [policies/cost-policy.yaml](policies/cost-policy.yaml). A deployment is ineligible if any required service can incur unapproved variable charges or if billing behavior cannot be established. Application quotas and alerts are defense in depth, not proof of a hard billing limit.
- Default to private access. Remote MCP exposure must preserve upstream security contracts and have explicit authentication, authorization and project isolation where required. A gateway must not bypass loopback-only or other upstream safety constraints.
- No source, memory, telemetry or derived data may be exported to an external provider without authorization for that data and destination.
- Runtime secrets and state are not stored in Git. Deployment contracts must define state ownership, backup and recovery before managing persistent data.
- Mutating operations require explicit Owner approval for the environment, action and scope; no automatic paid fallback, deployment, or destructive recovery.

## 3. Common hosting contract

### 3.1 Responsibility and identity

Upstream products own their MCP protocol and tool semantics, request authentication and application authorization, data/schema consistency, runtime lifecycle and product safety. Eternal owns deployment composition, infrastructure identity, artifact selection, private ingress/TLS, approved identity infrastructure, secret injection, health monitoring, resource limits and operational recovery. Client configuration belongs to dotfiles-ai or the relevant client repository.

Every deployment has an explicit service ID, environment ID, operator-owned host/target, fixed endpoint mapping and storage owner. These are deployment identifiers, not authorization claims. Do not accept caller-selected host paths, destinations or upstream URLs. Do not silently route to another service, environment, project, workspace or backend after a failure.

### 3.2 Deployment admission

Before authorizing live deployment, record a service-specific manifest or equivalent configuration and evidence with these fields. This table defines required information, not an implemented schema or validator.

| Field | Required evidence or decision |
| --- | --- |
| Identity | Service, environment, host, resource owner, authorized principals and data scope |
| Artifact | Exact release and image digest, or full source commit plus verified build/artifact provenance; rollback artifact |
| Runtime | Supported upstream entry point, runtime version, flags, configuration, dependencies, UID/GID, mounts and ownership |
| MCP interface | Upstream-approved remote endpoint, Streamable HTTP protocol revision(s), supported clients and authentication flow, session/lifecycle behavior and permitted tools |
| Network | Private ingress endpoint, TLS trust and verification, DNS/Host/Origin rules, upstream network boundary and allowed egress destinations |
| Authorization | Authentication method, verified principal mapping, service/tool/project/workspace scopes, revocation and denial behavior |
| Secrets | Secret references, injection method, access permissions, rotation and redaction procedure; no values in Git |
| State | Named persistent volume/path, owner, schema/embedding compatibility, backup method, restore procedure and rollback limits |
| Availability | Liveness and readiness criteria, request/initialization timeout, cancellation, concurrency and resource limits, restart and failure behavior |
| Observability | Sanitized metrics and logs, bounded retention, alert destination and storage limits |
| Economics and data | Current billing/entitlement evidence for every dependency and destination, no variable billing, data-export approval where applicable |
| Approval | Owner decision for exact artifact, target, exposure, data scope, cost eligibility and permitted actions |

Incomplete, unknown, inconsistent or unverified mandatory admission evidence blocks the affected live operation. A candidate may still be designed or tested offline within separately authorized scope. A proposed artifact or a source inspection is not deployment approval.

### 3.3 Access and protocol

- A service must explicitly support remote operation upstream. Do not expose a local-only port or retrofit a stdio relay to bypass its contract.
- Bind the public-facing concept of an endpoint to an approved private network; there is no public unauthenticated endpoint. Use TLS with verified peer identity; do not disable certificate validation. Restrict direct backend access to the intended ingress or trusted clients.
- Record compatible MCP protocol revisions, transport and client versions. Follow the applicable [MCP specification](https://modelcontextprotocol.io/specification) for transport and authorization. If OAuth is used, enforce its applicable metadata, resource/audience, token and scope requirements. A private pilot may use an explicitly supported scoped credential mechanism only if the upstream and selected clients support it; do not claim general OAuth interoperability from that pilot.
- Authenticate requests, enforce tool-level and data-level authorization within the upstream service, and bind any protocol sessions to the authorized principal and data scope. A session ID, route, project ID or ingress login is not by itself authorization. Unknown/expired/revoked credentials, unknown scope, unsupported protocol and unsafe Host/Origin values must be denied. Do not trust arbitrary forwarded identity headers.
- Apply bounded request size, timeouts, concurrency and response/resource limits; support upstream cancellation and clean shutdown. Do not expose secrets, raw source, memory payloads or sensitive paths in operational logs. Avoid unbounded retries and automatic cross-service fallback.

### 3.4 Runtime, state and recovery

- Prefer operator-owned compute and independent service-specific Compose deployments; use Terraform only when managed resources justify it. Isolate each service's processes, network permissions and writable storage. Do not mount a Docker socket, host root or unrelated data into a service. Use least privilege and explicit resource limits.
- Separate durable data from disposable runtime/cache state. Use only upstream-supported filesystem, database, locking and migration patterns. Validate mounts and identity before admitting writers. No shared mutable Nexus index across worktrees.
- Readiness must reflect actual ability to serve the intended workload, including required persistence and initialization. A running process or successful MCP handshake alone is insufficient. Keep health details private and sanitized.
- Record an upstream-compatible consistent backup method, restore into an isolated location, and verify recoverability before placing valuable data at risk. Do not copy an actively written SQLite main file as a complete backup. Pin previous runtime artifacts; after an incompatible migration, do not roll back binaries against an incompatible schema. Restore only through separately authorized recovery; no automatic destructive reset.
- On resource exhaustion, unavailable dependency, policy or identity failure, deny affected work or report degraded/not-ready according to upstream semantics. Never enable a paid provider, broaden access, switch storage, or silently discard state to restore availability.

### 3.5 Verification and rollout

Before remote exposure, prove the upstream contract and selected client's compatibility in an authorized isolated environment. Validate normal use and denial paths, data isolation, protocol negotiation and cancellation where applicable, resource exhaustion, sanitized logs, readiness and recovery. Evidence must identify the tested artifact, environment and configuration. A document, successful build or static check is not live verification.

Owner approval is required independently for provisioning, data transfer, exposure, migration, live tests and rollout as applicable. Do not automatically deploy on upstream releases. Record actual observations, distinguish NOT_RUN, UNKNOWN and observed failures, and stop at the authorized scope.

## 4. Product integration

### 4.1 ChronosGraph

ChronosGraph remains the first deployment candidate. [ChronosGraph #386](https://github.com/yohi/chronos-graph/issues/386) is closed for the remote pilot first released in v3.3.0; the [v3.3.1 remote MCP contract](https://github.com/yohi/chronos-graph/blob/v3.3.1/docs/remote-mcp.md) is the integration reference. The upstream reports automated SDK/application and actual OpenCode 2.4.2 acceptance for the original pilot; Eternal admission (Stage D) remains outstanding. The default stdio mode remains independent.

- Use the upstream opt-in `context-store-remote` interface, stateless Streamable HTTP and scoped static Bearer credentials. The pilot exposes only `memory_save` and `memory_search` in the server-bound authorized project. Preserve credential, Host/Origin and tool authorization boundaries; do not assume general OAuth or multi-tenant support.
- Select a pinned source build or admitted immutable artifact under §3.2. Preserve upstream non-root UID/GID, read-only root, dedicated host-local SQLite volume with one writer, pinned offline local embedding model and private ingress. Mount the credential directory read-only rather than the registry file itself, so atomic replacement and next-request revocation work as specified. Keep health endpoints private and block runtime egress.
- Use the upstream backup/restore and forward-only migration contract. Do not treat a save timeout as a confirmed failure or retry it blindly; cancellation and forced termination have documented limits. Review upstream SDK advisory mitigations, log-boundary limitations and resource needs for the admitted artifact and data scope.
- Verify the exact artifact, environment, selected client configuration and TLS, credential lifecycle, persistence and recovery, security and billing eligibility under §3 before deployment. Synthetic-data pilot only unless a separate real-data admission decision is made. See [architecture](docs/architecture.md#first-pilot-chronosgraph) and [Eternal #2](https://github.com/yohi/eternal/issues/2).
- Eternal implementation: [deployments/chronos-graph](deployments/chronos-graph/) (Docker Compose) and the [runbook](docs/operations/chronos-graph.md). Stage D remains NOT_RUN.

### 4.2 Nexus

Nexus remains independently usable in standalone and managed local modes. [Nexus #389](https://github.com/yohi/nexus/issues/389) is closed for the released [v3.0.0](https://github.com/yohi/nexus/releases/tag/v3.0.0) Managed Remote pilot. The [versioned upstream integration contract](https://github.com/yohi/nexus/blob/v3.0.0/docs/remote/eternal-integration-contract.md) and [upstream SPEC §15](https://github.com/yohi/nexus/blob/v3.0.0/SPEC.md#15-managed-remote-pilot) define the product behavior. Upstream contract availability does not establish artifact admission, deployment approval, cost eligibility or live readiness.

- For this pilot, preserve the upstream fixed-workspace, approved-commit, read-only tool and static Bearer authorization boundaries. The separate `serve-remote` listener binds loopback; its private Tailscale Serve topology excludes Funnel and public ingress. Do not tunnel the existing local-only interface or substitute ingress authentication for upstream authorization.
- Preserve upstream process, source and storage constraints, including a dedicated non-root UID, read-only dedicated clone, private writable witness directory, external configuration and separate commit-bound storage. Use the upstream contract for exact settings, permissions, lifecycle, logs and recovery. LSP and shared embedding reuse are disabled in this pilot.
- Before deployment, verify the exact immutable artifact, host/permissions, supported client headers, approved data and revision, private connectivity, cost eligibility and recovery/monitoring under §3. Track remaining upstream conditions through [Nexus #392](https://github.com/yohi/nexus/issues/392) and [Eternal #2](https://github.com/yohi/eternal/issues/2).
- No automatic workspace discovery, Global Manager, cross-worktree fallback, shared mutable store or release-triggered rollout. The ChronosGraph-first candidate decision remains unchanged.
- Eternal implementation: [deployments/nexus](deployments/nexus/) (systemd) and the [runbook](docs/operations/nexus.md), including the #392 pre-rollout mapping. Admission remains NOT_RUN.

## 5. Deployment implementation

This section is normative for the operator tooling in `bin/eternalctl` and `deployments/`. Upstream contracts remain authoritative for product behaviour; where they conflict, the upstream contract wins and the Eternal definition must be corrected.

### 5.1 Structure

- One directory per service under `deployments/<service>/`: the deployment definition (Compose file or systemd unit template), an `artifact.lock.json` pinning the full source commit, base image digest and build inputs, a `service.env.example` and an `admission.template.json`. No secret, credential, state or real host value is committed.
- Environment-specific values live in a host-local `KEY=VALUE` file outside Git (default `/etc/eternal/<service>.env`). Unknown keys, duplicates, shell expansion and invalid values fail. Nexus keys use the `NX_` prefix because upstream refuses any `NEXUS_*` variable.
- `eternalctl` is stdlib-only Python. It is the single entry point for preflight, admission, lifecycle, backup/restore, upgrade/rollback, credential files, egress guard and ingress checks. It never calls cloud APIs, never changes Tailscale, DNS or ACLs and never deletes service data. Terraform is not used: no managed cloud resource exists.

### 5.2 Admission and fail-closed rules

- Every state-changing action evaluates the host-local admission record against [policies/cost-policy.yaml](policies/cost-policy.yaml) first (§3.2 fields in machine-checkable form). Missing or inconsistent evidence, unknown or variable billing, a policy-denied provider, an unlisted action or artifact, non-synthetic data, Funnel/public exposure or a policy that no longer parses to the enforced invariants denies the action. Fixed subscriptions require Owner approval and must fit the budget. Cloudflare Tunnel is denied for Nexus regardless of policy candidates.
- Preflight runs before every start and refuses on any failure: host identity, ownership and modes, local filesystem type (ext4, xfs, btrfs, zfs), free capacity, credential/token file validity, runtime egress guard, clone and storage invariants and required host tools. Missing tools are failures, not skips.
- Stopping, status, health and backup never require admission. Nothing restarts at boot without preflight; there is no automatic rollout, rollback, paid fallback or destructive recovery.

### 5.3 ChronosGraph

Docker Compose from the upstream Dockerfile and reference composition. The image is built locally from the pinned commit and admitted by image ID; start verifies the ID of the tag and of the running container. Runtime: UID/GID 10001, read-only root, tmpfs `/tmp`, no capabilities, `no-new-privileges`, `pull_policy: never`, loopback publish only, data bind mount (`10001:10001 0700`), credentials directory mounted read-only, 60 s stop grace, `on-failure:3`, memory/CPU/PID limits and json-file log rotation. Runtime egress is blocked by a dedicated bridge without masquerade plus `DOCKER-USER` and `INPUT` drop rules for new connections from that bridge, verified by preflight. Credential changes are atomic same-directory renames (`root:10001 0440`). Backups use the SQLite online backup API (upstream command when running) with a manifest; restore prepares an isolated directory only; rollback is permitted only when the stored migration set equals the previous artifact's.

### 5.4 Nexus

A hardened systemd unit runs the pinned release built with `npm ci` in an isolated build and installed root-owned and read-only with its own Node.js and a verified tree digest. The service user is dedicated, non-root, with a private HOME outside `/home` and `/root`. The clone is owned by another user, read-only to the service, clean, at the approved commit, without forbidden local Git keys, with a service-owned `0700` `.nexus` witness excluded from Git. Storage is `<workspace>-<release12>-<commit12>`, so any commit or release change uses a fresh storage root and rollback reuses the matching bound root; storage is never deleted. The unit sets only `HOME`, `PATH=/usr/bin:/bin` and `LANCEDB_LOG=off`; it uses `ProtectSystem=strict` with writable storage, witness and HOME only, `IPAddressDeny=any`/`IPAddressAllow=localhost`, no capabilities, resource limits and a journald namespace with bounded retention. Exit status 75 (lost writer lease) is never restarted automatically.

### 5.5 Ingress

Both services listen on loopback. Private HTTPS uses Tailscale Serve to the loopback port (Nexus on 443 because `externalHost` accepts only the bare host or port 443; ChronosGraph on 8443 with exact Host allow-list entries). Eternal prints the Serve command for the Owner and verifies the mapping and disabled Funnel read-only; an unavailable Tailscale CLI is UNKNOWN, never success.

## 6. Acceptance boundary

The architecture contract is ready for Owner decision when hosting admission, responsibility boundaries, the first pilot and explicit blockers are documented and reconciled with the cost policy. The deployment definitions in §5 are ready for an Owner pilot decision when their offline verification is recorded in [docs/verification.md](docs/verification.md). The first deployment still requires an eligible built artifact, verified host and billing terms, approved authorization and environment, and actual runtime evidence. No live deployment, cost enforcement, authorization or recovery is established by this contract or by offline tests alone.
