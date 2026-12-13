# Operations

This guide covers the operator workflow shared by every Eternal deployment. Service runbooks: [ChronosGraph](operations/chronos-graph.md), [Nexus](operations/nexus.md), [Remote MCP ingress](operations/remote-ingress.md), and the [isolated Linux acceptance lab](operations/isolated-lab.md). [SPEC.md](../SPEC.md#5-deployment-implementation) is the normative contract; the [verification record](verification.md) lists what has and has not been observed.

> [!IMPORTANT]
> No service is deployed. Every live action below requires a separate Owner authorization for the exact host, artifact, exposure and data scope. A passing command or test does not authorize the next step.

## Tooling

`bin/eternalctl` is a stdlib-only Python 3.12+ CLI. It reads a host-local configuration file, evaluates the admission record against the canonical [cost policy](../policies/cost-policy.yaml), runs fail-closed preflight checks and then drives Docker Compose (ChronosGraph) or systemd (Nexus). Remote MCP ingress includes strict manifest validation, read-only plans and Cloudflare discovery, fixture-only lifecycle testing, create-only Host preparation, logical/physical Host identity mapping and Owner-mediated Target Evidence binding. Host preparation and evidence are unverified on real Hosts. A read-only Evidence revalidation primitive exists, but forwarding activation remains blocked because no trusted isolated execution boundary or forwarding Apply path integrates it. Cloudflare mutation and Origin activation remain blocked; see the [ingress runbook](operations/remote-ingress.md).

```bash
bin/eternalctl policy-check
bin/eternalctl <service> --config /etc/eternal/<service>.env <operation>
```

Exit codes: `0` success, `1` refused or failed operation, `3` failed preflight or check, `4` admission denied.

## Host-local files

None of these files belong in Git; `.gitignore` excludes their names as a second line of defence.

| File | Owner and mode | Purpose |
| --- | --- | --- |
| `/etc/eternal/<service>.env` | `root:root 0600` | Environment-specific values, started from `deployments/<service>/service.env.example`. `KEY=VALUE` only, no shell expansion. Unknown keys fail. |
| `/etc/eternal/<service>.admission.json` | `root:root 0600` | Owner decision and billing evidence, started from `deployments/<service>/admission.template.json` |
| Service state directory | `root 0700` | `state.json` (recorded artifacts, current/previous selection, history), operation lock, build sources |

## Admission record

Admission is evaluated only by operations whose implementation calls it. The exact CLI-to-action mapping and the additional Nexus network checks are normative in [SPEC §5.2](../SPEC.md#52-admission-and-fail-closed-rules). In particular, ChronosGraph `egress-guard apply` is evaluated as `start`; `restore` and `restore-check` are evaluated as `restore`; Nexus `install-release` is evaluated as `build`; `prepare`, `update-commit` and `tokens add/remove` use `prepare`, `update_commit` and `credentials` respectively.

An admitted action is not a guarantee that an operation can run. Required root privileges, valid host configuration, files, tools, service state and other operation preconditions still apply. Conversely, an operation that does not evaluate admission is not authorized to bypass those requirements or to perform a separate Owner-gated action.

When an operation evaluates admission, it is denied when any applicable condition is true:

- the record is missing, malformed, or for another service, environment or host (the configured host ID must equal the real hostname);
- the Owner decision is not approved, lacks `approvedBy`/`approvedAt`, or does not list the action;
- the artifact (ChronosGraph image ID, Nexus release or workspace commit) is not listed;
- `dataScope` is not `synthetic` (real data needs a separate decision);
- the exposure record does not state `funnel: false` and `public: false`, or an operation evaluated as `ingress` lacks `exposure.approved`;
- a `build` lacks `build.egressApproved` for the download destinations in the artifact lock;
- any dependency has billing other than `no_charge`, `existing_fixed` or Owner-approved `fixed_subscription`, lacks evidence, does not state `variableCharges: false`, uses a provider the policy denies, or fixed subscriptions exceed the policy budget;
- the cost policy itself cannot be parsed or no longer matches the enforced invariants.

Nexus `prepare` and `update-commit` additionally require `network.egressApproved: true`, the configured repository URL in `network.approvedRepositories`, and a `nexus_repository` dependency whose `repository` matches that URL and whose billing evidence passes the normal dependency checks. The exact target workspace commit must be Owner-approved; `update-commit` also checks the configured release. `prepare` does not pass a release to admission; release installation separately evaluates `build` against the pinned release and `nexus_build_downloads` billing evidence.

The templates are deliberately inadmissible: Tailscale and download billing are `unknown` until the Owner records evidence. Check without side effects:

```bash
bin/eternalctl chronos-graph admission-check --action start --image sha256:<approved-image-id>
```

`admission-check --action ...` is an explicit evaluation of the requested action only; it does not cause another command to evaluate or enforce that action. `stop`, `status`, `health`, `preflight`, `backup`, `verify-backup`, validation commands, `egress-guard check`, and `ingress plan/check` do not evaluate admission. This does not mean these operations always succeed: for example, `stop` still requires root and a functioning service manager.

## Lifecycle semantics

| Operation | Behaviour |
| --- | --- |
| `preflight` | Read-only checks. Lists every `PASS`/`FAIL`; any failure blocks start |
| `start` | Admission, preflight, exact artifact verification, start, then wait for upstream readiness. Not-ready is reported as an error; nothing is rolled back automatically |
| `stop` | Graceful stop with a 60 s budget (above the upstream drain budget) |
| `restart` | `stop` followed by the full `start` path; ChronosGraph and Nexus admission is evaluated as `restart`, not `start` |
| `status`, `health` | Loopback probes of the private health routes; output contains status codes and sanitized reasons only |
| `backup` | Consistent backup into the root-only backup directory with a manifest |
| `restore` | Prepares an isolated copy; never overwrites live data |
| `upgrade` | Pre-upgrade backup, then switch to an admitted artifact |
| `rollback` | Returns to the previous artifact only when the stored schema allows it |

The Nexus units are never enabled for boot. ChronosGraph Compose uses `restart: "no"` so Docker does not automatically restart it after a host or daemon restart; run `eternalctl chronos-graph start` after reboot to repeat admission and preflight. A container using `on-failure` may be restarted by Docker when its saved exit status is non-zero; that restart would bypass Eternal preflight, and is not used by this deployment.

## Runtime egress and ingress

- ChronosGraph runs on a dedicated bridge without masquerade. `egress-guard apply` (root) inserts `DOCKER-USER` and `INPUT` drop rules for new connections from that bridge; `preflight` refuses to start while either rule is missing. The rules are not persistent, so re-apply them after a reboot.
- Nexus runs with systemd `IPAddressDeny=any` and `IPAddressAllow=localhost`: only the Tailscale Serve proxy (in) and the local Ollama (out) are reachable.
- Both services listen on loopback only. `ingress plan` and `ingress check` are read-only and do not invoke admission. Before any exposure, the Owner must separately approve the exact private ingress and obtain a passing `admission-check --action ingress`. The plan prints a Tailscale Serve command for the Owner to execute manually; Eternal neither executes nor technically enforces that manual operation. `ingress check` only verifies the configured HTTPS-to-loopback mapping and that Funnel is off. A missing Tailscale CLI is reported as `UNKNOWN`, never as success.

## Logs and retention

| Service | Stream | Retention control |
| --- | --- | --- |
| ChronosGraph | Container stdout/stderr (upstream redaction and audit log) | Docker `json-file` rotation: `CHRONOS_LOG_MAX_SIZE` × `CHRONOS_LOG_MAX_FILE` |
| Nexus | stderr (upstream redaction and audit line) | journald namespace `eternal-nexus`: `NX_JOURNAL_MAX_USE`, `NX_JOURNAL_RETENTION` |
| Nexus | `storageRoot/runtime/indexer.log*` | Rotated by Nexus; removed only with its storage root |

No external telemetry is configured. Read logs locally (`docker compose logs`, `journalctl --namespace=eternal-nexus -u eternal-nexus`).

## Offline verification

```bash
make test        # fixture and static contract tests, unprivileged
make test-root   # ownership/permission tests in a disposable network-less container
make lint        # ruff and markdownlint-cli2
```

These checks do not build artifacts or start services. Record live observations separately in the [verification record](verification.md).
