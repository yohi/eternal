# Eternal Specification

Status: hosting architecture contract with ChronosGraph and Nexus deployment definitions; selected offline checks are recorded in `docs/verification.md`. No service is deployed; broad offline and live verification are not established.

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

- A CLI operation evaluates admission only when its implementation calls the admission evaluator. The action mapping is:

  | CLI operation | Admission action |
  | --- | --- |
  | ChronosGraph `build` | `build` |
  | ChronosGraph `start`, `restart`, `upgrade`, `rollback` | `start`, `restart`, `upgrade`, `rollback` respectively |
  | ChronosGraph `egress-guard apply` | `start` |
  | ChronosGraph `restore`, `restore-check` | `restore` |
  | ChronosGraph `credentials init/add/revoke/remove` | `credentials` |
  | Nexus `install-release` | `build` |
  | Nexus `prepare` | `prepare` |
  | Nexus `update-commit` | `update_commit` |
  | Nexus `start`, `restart`, `upgrade`, `rollback`, `restore` | `start`, `restart`, `upgrade`, `rollback`, `restore` respectively |
  | Nexus `tokens add/remove` | `credentials` |

  `admission-check --action <action>` explicitly evaluates the supplied action and is diagnostic; it does not authorize later work or make another operation run admission. `stop`, `status`, `health`, `preflight`, `backup`, `verify-backup`, credential/token validation, `egress-guard check`, and both ingress subcommands do not evaluate admission. This exception means only that the admission evaluator is not called: it does not waive required root privileges, configuration, files, host tools, service state or other operation preconditions, and it does not guarantee success.
- Each operation that evaluates admission checks only the fields implemented by `lib/eternal/policy.py`: schema version, service/environment/host identity, Owner approval metadata and action list, synthetic data scope, the relevant approved image/release/workspace commit, build egress approval for `build`, private exposure flags (and ingress approval for `ingress`), operation-required dependency evidence, and the additional Nexus repository/network checks where applicable. This does not validate all §3.2 requirements: authentication method, authorization scopes, MCP compatibility and recovery procedures require separate review and must not be inferred from a passing admission check. Missing or inconsistent checked evidence, unknown or variable billing on a required dependency, a policy-denied provider, an unlisted action or artifact, non-synthetic data, Funnel/public exposure or a policy that no longer parses to enforced invariants denies the action. Fixed subscriptions on required dependencies require Owner approval and must fit the budget. Cloudflare Tunnel is denied for Nexus regardless of policy candidates.
- Billing classification, evidence, provider approval and monthly-cost checks apply only to dependencies required for the evaluated operation (including `host_compute`, and operation-specific dependencies). Other known dependencies are not billing-checked by admission; their presence does not establish cost eligibility and they require separate review. Malformed, duplicate or unknown dependency IDs can still be rejected as structural errors.
- Nexus `prepare` and `update-commit` additionally require `network.egressApproved: true`, `network.approvedRepositories` to contain the configured repository URL, and the `nexus_repository` dependency entry's `repository` value to match that URL. That required dependency must include acceptable billing, non-empty billing evidence, `variableCharges: false`, a valid monthly amount, and any required provider/fixed-subscription approval; the required `host_compute` dependency is checked as well. The Owner-approved action and workspace commit are also checked. `update-commit` additionally checks the configured Nexus release; `prepare` does not pass a release to admission. `install-release` separately checks the exact pinned release with action `build`, `build.egressApproved: true`, and the `nexus_build_downloads` dependency evidence.
- Preflight runs on `eternalctl` start paths and refuses on any failure: host identity, ownership and modes, local filesystem type (ext4, xfs, btrfs, zfs), free capacity, credential/token file validity, runtime egress guard, clone and storage invariants and required host tools. Missing tools are failures, not skips. It does not gate systemd or Docker automatic restarts.
- ChronosGraph uses Compose `restart: "no"` to prevent Docker restart-policy auto-starts outside `eternalctl`; direct manual Compose/Docker commands remain outside Eternal's technical enforcement. Nexus units are not enabled for boot, but `Restart=on-failure` can restart the unit after a non-zero process exit while systemd is managing it. Such an automatic restart is outside preflight: no guarantee is made that host, clone or storage changes are rechecked. There is no automatic rollout, rollback, paid fallback or destructive recovery.

### 5.3 ChronosGraph

Docker Compose from the upstream Dockerfile and reference composition. The image is built locally from the pinned commit and admitted by image ID; start verifies the ID of the tag and of the running container. Runtime: UID/GID 10001, read-only root, tmpfs `/tmp`, no capabilities, `no-new-privileges`, `pull_policy: never`, loopback publish only, data bind mount (`10001:10001 0700`), credentials directory mounted read-only, 60 s stop grace, `restart: "no"` (no daemon-policy restart; start through `eternalctl`), memory/CPU/PID limits and json-file log rotation. Runtime egress is blocked by a dedicated bridge without masquerade plus `DOCKER-USER` and `INPUT` drop rules for new connections from that bridge, verified by preflight. Credential changes are atomic same-directory renames (`root:10001 0440`). Backups use the SQLite online backup API (upstream command when running) with a manifest; restore prepares an isolated directory only; rollback is permitted only when the stored migration set equals the previous artifact's.

### 5.4 Nexus

A hardened systemd unit runs the pinned release built with `npm ci` in an isolated build and installed root-owned and read-only with its own Node.js and a verified tree digest. The service user is dedicated, non-root, with a private HOME outside `/home` and `/root`. The clone is owned by another user, read-only to the service, clean, at the approved commit, without forbidden local Git keys, with a service-owned `0700` `.nexus` witness excluded from Git. Storage is `<workspace>-<release12>-<commit12>`, so any commit or release change uses a fresh storage root and rollback reuses the matching bound root; storage is never deleted. The unit sets only `HOME`, `PATH=/usr/bin:/bin` and `LANCEDB_LOG=off`; it uses `ProtectSystem=strict` with writable storage, witness and HOME only, `IPAddressDeny=any`/`IPAddressAllow=localhost`, no capabilities, resource limits and a journald namespace with bounded retention. Exit status 75 (lost writer lease) is never restarted automatically.

Nexus reaches local Ollama only through a dedicated `stunnel` TLS proxy:

```text
Nexus systemd service
    | HTTPS 127.0.0.1:11435 (verified against the configured CA and IP identity)
    v
eternal-nexus-ollama-tls.service (eternal-nexus-proxy; stunnel)
    | HTTP 127.0.0.1:11434
    v
Local Ollama
```

`stunnel` and the distinct, non-root `eternal-nexus-proxy` account are required host prerequisites; Eternal does not install either. The proxy listens and connects only on IPv4 loopback and requires TLS 1.2 or later. The operator must arrange a server certificate valid for IP address `127.0.0.1`, signed by the CA trusted for this proxy, and a PEM bundle containing the server certificate (and any needed chain) followed by its private key. The proxy bundle is not readable by the Nexus service user; the proxy account must be able to read it. The Nexus service account must be able to read the CA file.

`prepare` creates the `config/` and `proxy/` directories but does not create TLS material. After `prepare`, place the CA certificate at `<base>/config/ollama-ca.pem` as `root:<Nexus service group>` mode `0440`; place the server certificate bundle at `<base>/proxy/ollama-server.pem` as `root:<proxy service group>` mode `0640`. The `proxy/` directory is `root:<proxy service group>` mode `0750`. Preserve these separate group boundaries so the Nexus process cannot read the private key and the proxy process can traverse its directory and read the bundle. The generated Nexus unit sets `NODE_EXTRA_CA_CERTS` to the CA file; the verified HTTPS probe also uses that CA and connects to `127.0.0.1`, so the certificate must match that IP identity. Preflight checks `stunnel`, account separation, certificate parsing, ownership/modes and user readability.

At start, Eternal writes the proxy and Nexus unit/configuration, reloads systemd, starts the TLS proxy, then polls the verified HTTPS `/api/tags` endpoint for the configured Ollama model before starting Nexus. A failed Ollama verification fails closed and stops the proxy; failure to start the Nexus unit after a successful probe also stops the proxy. Nexus readiness is then checked separately; a readiness failure is reported without automatic rollback.

### 5.5 Ingress

Both services listen on loopback. Private HTTPS uses Tailscale Serve to the loopback port (Nexus on 443 because `externalHost` accepts only the bare host or port 443; ChronosGraph on 8443 with exact Host allow-list entries). `ingress plan` prints a command for an Owner to run manually; `ingress check` checks the configured Serve mapping and disabled Funnel read-only. Neither operation invokes admission or runs/controls the manual Tailscale command. Before actual exposure, the Owner must approve the exact private ingress and separately obtain a passing `admission-check --action ingress`; that check is a decision aid, not a technical gate around the manual command. An unavailable Tailscale CLI is UNKNOWN, never success.

### 5.6 Remote MCP provisioning boundary

`eternalctl ingress` validates strict JSON manifests under `deployments/ingress/` and emits a read-only plan whose identity covers the complete validated manifest. Its explicit Cloudflare discovery command performs bounded, sanitized GET requests for hostname routes, Gateway rules, MCP Portals and MCP Servers; it neither establishes policy effectiveness nor authorizes mutation. Fixture-only `apply` and `adopt` exercise complete-manifest plan binding, ownership and idempotency against isolated state using exclusive, permission-restricted writes. Legacy fixture state without a manifest identity is rejected. The fixture backend is not a live admission or deployment mechanism.

Create-only Host preparation code is implemented but has not been applied or verified on a Host. Manifest `service.hostId` is a logical placement ID; Host-local configuration maps it to physical hostname, machine-id SHA-256, address and SSH Host Key. A Git revision is never a physical Host identity. Target-side admission requires matching manifest, deployment and approval environments and verifies the selected ChronosGraph artifact, running container image, exact loopback port mapping and upstream `/readyz`. A short-lived unsigned Target Evidence can be exported to a root-only file and bound to a read-only Gateway Plan only after the Owner separately inspects and transfers the exact Evidence and confirms its canonical digest. The challenge is derived from the current Gateway Host Plan identity, preventing reuse with a changed Gateway Plan. This is a point-in-time Owner-mediated identity check, not cryptographic sender authentication or continuous runtime attestation. A read-only revalidation primitive exists, but no forwarding Apply path integrates it and no trusted isolated execution boundary is available; isolated, persistent and unattended forwarding therefore remain BLOCKED. Cloudflare mutation, Origin activation, TLS issuance/renewal, live credential registration/rotation, live adopt, disable and rollback also remain BLOCKED pending scoped adapters, runtime billing evidence, Owner approval and safe compensation. Plans must fail closed on unknown cost, unverified Cloudflare policy effectiveness, placeholder identities, drift, and upstream contract exclusions. Nexus v3.0.0 explicitly excludes Cloudflare Tunnel; Eternal must not bypass that upstream contract.

See the [Remote MCP ingress runbook](docs/operations/remote-ingress.md) for the implemented commands and current blockers.

## 6. Acceptance boundary

The architecture contract is ready for Owner decision when hosting admission, responsibility boundaries, the first pilot and explicit blockers are documented and reconciled with the cost policy. The deployment definitions in §5 are ready for an Owner pilot decision when their offline verification is recorded in [docs/verification.md](docs/verification.md). The first deployment still requires an eligible built artifact, verified host and billing terms, approved authorization and environment, and actual runtime evidence. No live deployment, cost enforcement, authorization or recovery is established by this contract or by offline tests alone.
