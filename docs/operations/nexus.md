# Nexus Operations

Runbook for the Nexus Managed Remote deployment defined in [deployments/nexus](../../deployments/nexus/). The product contract is upstream: [Eternal Integration Contract v1](https://github.com/yohi/nexus/blob/v3.0.0/docs/remote/eternal-integration-contract.md) and [SPEC §15](https://github.com/yohi/nexus/blob/v3.0.0/SPEC.md#15-managed-remote-pilot). Shared workflow: [operations](../operations.md).

> [!IMPORTANT]
> ChronosGraph is the first pilot. Do not start Nexus before the Owner decides on the [#392](https://github.com/yohi/nexus/issues/392) pre-rollout checks below. Each stage needs its own authorization.

## Why systemd

The contract requires a loopback-only listener reached by Tailscale Serve on the host, a dedicated UID whose storage-ownership coordination root is under its passwd HOME, a root-owned read-only clone with one service-owned witness directory, and a Git executable in a directory the service cannot write. A host systemd unit expresses all of these directly and adds kernel-enforced isolation (`ProtectSystem=strict`, `IPAddressDeny=any`, no capabilities). A container would need host networking and identity mapping to achieve the same, with no gain.

## Deployment shape

| Item | Value |
| --- | --- |
| Artifact | `yohi/nexus` `fc695323a1ad2e5dfe547d9dfeb1bd17f5d8a535` (v3.0.0) built with `npm ci` in an isolated Docker build ([Dockerfile](../../deployments/nexus/build/Dockerfile), pinned `node:24-bookworm-slim` digest), exported with its Node.js binary to `releases/<commit>/`, root-owned and read-only, with a tree digest verified at every start |
| Runtime | [eternal-nexus.service](../../deployments/nexus/eternal-nexus.service.in): `node … nexus.js serve-remote --config <base>/config/remote-config.json` as the dedicated user; the unit sets `LANCEDB_LOG=off`, `HOME`, `PATH=/usr/bin:/bin` and `NODE_EXTRA_CA_CERTS` for the local Ollama CA |
| Source | `<base>/clone` owned by `NX_CLONE_OWNER`, read-only to the service, at `NX_APPROVED_COMMIT`, clean, no forbidden local Git keys, `/.nexus/` in `.git/info/exclude`; `<clone>/.nexus` service-owned `0700` |
| Storage | `<base>/storage/<workspace>-<release12>-<commit12>`, service-owned `0700`, bound by Nexus to workspace and commit. A new release or commit always gets a fresh directory; old ones are never deleted |
| Config | `remote-config.json` and `nexus-runtime.json` (`root:<svc> 0640`); local Ollama only, `maxConcurrency` 1 |
| Tokens | `<base>/secrets/tokens.json`, service-owned `0600`, hashes only, scoped to the one workspace, read at startup |
| Network | `127.0.0.1:${NX_LISTEN_PORT}`; Tailscale Serve HTTPS 443 → loopback; `externalHost` = Tailscale name |
| Limits | `MemoryMax=8G`, `CPUQuota=400%`, `TasksMax=512` (externalized); upstream request limits only lowered |
| Logs | journald namespace `eternal-nexus` (200 MiB, 14 days by default); `indexer.log*` rotated by Nexus |

## Local Ollama TLS proxy

Nexus does not connect to Ollama's HTTP endpoint directly. A dedicated `stunnel` service terminates verified TLS on loopback and forwards to the local Ollama HTTP listener:

```text
Nexus systemd service
    | HTTPS 127.0.0.1:11435
    v
stunnel (eternal-nexus-proxy)
    | HTTP 127.0.0.1:11434
    v
Local Ollama
```

Before `prepare`, an Owner-approved host setup must provide:

- `stunnel` on `PATH`, plus the existing dedicated non-root `eternal-nexus` service account and a separate non-root `eternal-nexus-proxy` account with its own primary group. The proxy must not share the Nexus service identity.
- Local Ollama listening only on `127.0.0.1:11434`, with the configured embedding model already present. Obtaining a model is a separate Owner-approved download.
- The host-local configuration and admission record, including approval for the exact action and network destination where required. `prepare` requires the `prepare` action plus `network.egressApproved: true`, the configured repository in `network.approvedRepositories`, and matching `nexus_repository` billing evidence. It also checks the approved workspace commit. `install-release` separately requires `build` admission, approval of the pinned release, `build.egressApproved: true` and `nexus_build_downloads` evidence. See [SPEC §5.2](../../SPEC.md#52-admission-and-fail-closed-rules) for evaluated fields and dependency rules.

`prepare` creates `<base>/config/` and `<base>/proxy/`, but it does not create or install TLS material. After `prepare`, the Owner must place:

| Path | Required owner/group and mode | Contents and access |
| --- | --- | --- |
| `<base>/config/ollama-ca.pem` | `root:<Nexus service group>`, `0440` | CA certificate trusted to sign the proxy server certificate; readable by Nexus |
| `<base>/proxy/` | `root:<proxy service group>`, `0750` | Proxy-only directory created by `prepare` |
| `<base>/proxy/ollama-server.pem` | `root:<proxy service group>`, `0640` | PEM server certificate/chain followed by its private key; readable by the proxy, not by the Nexus service user |

The server certificate must be valid for the IP identity `127.0.0.1` (an IP Subject Alternative Name), and its chain must validate against `ollama-ca.pem`. Keep the proxy and Nexus groups separate so Nexus cannot read the private key and the proxy can traverse `proxy/` and read its bundle. Eternal's preflight checks the file formats, exact ownership/modes, account separation and user readability; the live HTTPS probe checks the CA trust and IP identity.

## #392 pre-rollout mapping

| #392 item | Eternal mechanism | State |
| --- | --- | --- |
| Owner decision on PR #390 review evidence | Admission `ownerDecision` | Owner decision pending |
| Client secret-expanded `Authorization` headers | Not testable offline; verify with the selected client | NOT_RUN |
| Tailscale plan and dependency billing | Admission dependencies; `unknown` billing denies every action | Evidence missing |
| Dedicated non-root UID, read-only clone, witness `0700`, `LANCEDB_LOG=off`, unwritable Git directory | `preflight` (as root, with `runuser` probes) and the rendered unit | Implemented; fixture-verified; not run on the target host |
| Retention for `indexer.log*` and audit logs | journald namespace limits; Nexus rotation | Implemented; values need Owner confirmation |

## 1. Host preparation (Owner, root)

Install `stunnel` through the host's approved package source, and create both service identities before running `prepare`. For example:

```bash
useradd --system --home-dir /var/lib/eternal-nexus --create-home --shell /usr/sbin/nologin eternal-nexus
chmod 0700 /var/lib/eternal-nexus
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin eternal-nexus-proxy
install -d -m 0755 -o root -g root /etc/eternal
install -m 0600 deployments/nexus/service.env.example /etc/eternal/nexus.env
install -m 0600 deployments/nexus/admission.template.json /etc/eternal/nexus.admission.json
```

Set the workspace, repository, approved commit and Tailscale name; the example deliberately fails validation until placeholders are replaced. Ensure local Ollama is already listening on `127.0.0.1:11434` and the configured model is present (an Owner action with its own download approval). Have the CA and IP-SAN server certificate/private-key bundle issued or supplied through the Owner-approved certificate process; do not place either private key in Git.

## 2. Install the release and prepare the workspace

```bash
# First prepare deployments/nexus/artifact.lock.json and its pinned build inputs
# for the new release B; review and approve its build destinations/artifact.
bin/eternalctl nexus install-release    # build admission must approve B, its downloads and billing first
bin/eternalctl nexus prepare            # prepare admission plus repository/network approval
```

After `prepare` creates the destination directories, install the Owner-provided certificate files with the exact ownership and modes in the table above. Then continue:

```bash
bin/eternalctl nexus tokens add --id laptop   # credentials admission; SHA-256 from stdin
bin/eternalctl nexus preflight
```

Generate tokens with the installed release in a network-less shell, for example `<base>/releases/<commit>/node/bin/node <base>/releases/<commit>/app/dist/bin/nexus.js serve-remote --generate-token`. Deliver the token through a secret store; store only the hash.

## 3. Start and expose

```bash
bin/eternalctl nexus start
bin/eternalctl nexus status
bin/eternalctl nexus preflight --check-ollama
bin/eternalctl nexus admission-check --action ingress
bin/eternalctl nexus ingress plan     # tailscale serve --bg --https=443 http://127.0.0.1:9300
bin/eternalctl nexus ingress check
```

`start` writes the TLS proxy config and both units, reloads systemd, starts the proxy, and polls verified HTTPS `/api/tags` at `127.0.0.1:11435` until the configured model is available before starting Nexus. It then waits for Nexus `/ready` (initial indexing can take long; default 30 minutes). A failed Ollama probe fails closed and stops the proxy; failure to start the Nexus unit also stops the proxy. A later Nexus readiness failure is reported without automatic rollback. A latched `SOURCE_MISMATCH`, `INDEX_MISMATCH` or `SOURCE_CHANGED` aborts immediately: investigate before restarting.

The `admission-check --action ingress` command explicitly evaluates the ingress action but does not enforce the manual Tailscale operation. `ingress plan` only prints a command; it does not run it or evaluate admission. Only after the separate Owner approval and passing admission check may the Owner run the printed Tailscale Serve command manually. `ingress check` is read-only verification of the configured path and Funnel state.

## Commit update, upgrade and rollback

- Commit: set `NX_APPROVED_COMMIT` and add it to the admission record, then `bin/eternalctl nexus update-commit --commit <sha>`. The service stops, the clone is fetched and checked out as its owner, permissions are restored and a fresh storage root is selected before start.
- Release: prepare and review an approved artifact lock and pinned build inputs for release B first. Before `install-release`, admit B for the `build` action and record approved build egress and required dependency billing evidence. `install-release` builds the release named by the lock; changing `NX_RELEASE` alone still targets release A in the current lock. After installation, set `NX_RELEASE` to B, approve B and the `upgrade` action in the admission record, then run `bin/eternalctl nexus upgrade --release <B-sha>`.
- Rollback: set both values to the previous pair recorded in `state.json`, then `bin/eternalctl nexus rollback`. Its existing storage (bound to that pair) is reused.

`update-commit` requires the `update_commit` action, the exact approved release and workspace commit, `network.egressApproved: true`, the configured repository in `network.approvedRepositories`, and matching `nexus_repository` billing evidence. Removing obsolete storage roots or rebuilding an index is a manual, Owner-approved operation; Eternal never deletes them.

If `update-commit` fails after checkout but before saving `state.json`, `previous` may still describe an older selection rather than the selection that was running immediately before the attempted update. On a first update, `previous` may be absent, so `rollback` fails and does not restore the prior choice. Do not treat that state as a successful rollback: inspect the checked-out commit and state, stop the service if needed, then explicitly restore the previously approved commit and matching configuration under Owner authorization before running the normal admission and preflight/start flow. This recovery is separate from the `rollback` procedure above.

## Tokens, backup and restore

Tokens are read at startup. Rotation follows upstream: add the new hash, `restart`, deliver and confirm, remove the old hash, `restart`, then confirm the old token gets 401.

`bin/eternalctl nexus backup` archives operator state (config, hash-only token file, `state.json`) to `<base>/backups` (`root 0600`). The index is derived data and is recreated from the approved commit. `restore --archive --target-dir` extracts an archive into an empty directory outside the base for review only.

## Failure handling

| Symptom | Meaning | Action |
| --- | --- | --- |
| Startup `serve-remote <check> check failed` | Upstream fail-closed check | Fix the named precondition; do not weaken it |
| Exit 75 | Writer lease lost; systemd does not restart | Investigate storage ownership before `start` ([#391](https://github.com/yohi/nexus/issues/391) affects tests only) |
| `/ready` `INDEX_PENDING` | Indexing in progress | Wait; check Ollama |
| `/ready` latched mismatch | Source or index differs from the approved commit | Verify the clone; restart only after the cause is known |
| Storage bound to another commit | Wrong storage root | Use the commit-bound root selected by Eternal |

## Accepted upstream risks

Static tokens until rotation; a compromised tailnet device with a token keeps its access; the listener shares a process with the writer; the 5-second sweep window; trust in the clone's object store; the 256 MiB approved-blob limit; redaction does not cover other native loggers; witness writes are not guaranteed to latch; `forbiddenPathProbes` proves nothing beyond the listed paths.
