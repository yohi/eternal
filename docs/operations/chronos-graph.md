# ChronosGraph Operations

Runbook for the ChronosGraph remote MCP deployment defined in [deployments/chronos-graph](../../deployments/chronos-graph/). The product contract is upstream: [remote MCP v3.3.1](https://github.com/yohi/chronos-graph/blob/v3.3.1/docs/remote-mcp.md). Shared workflow: [operations](../operations.md).

> [!IMPORTANT]
> Synthetic data only. Each numbered stage below needs its own Owner authorization; stop after any failure.

## Deployment shape

| Item | Value |
| --- | --- |
| Artifact | Local build of `yohi/chronos-graph` `6f9ed86f2b157e8cfb86287934b458a36624f26f` (v3.3.1) with the upstream `docker/remote/Dockerfile`, pinned base digest, `uv.lock` and model revision `18b60fb8c2b9df296fb4212bb7d23ef94e579cd3` ([artifact lock](../../deployments/chronos-graph/artifact.lock.json)). Admitted by image ID |
| Runtime | Docker Compose ([compose.yaml](../../deployments/chronos-graph/compose.yaml)), `context-store-remote`, UID/GID 10001, read-only root, tmpfs `/tmp`, all capabilities dropped, `no-new-privileges` |
| State | Bind mount of `CHRONOS_DATA_DIR` (`10001:10001 0700`, local filesystem) as `/data`; one writer |
| Credentials | `CHRONOS_CREDENTIALS_DIR` (`root:10001 0750`) mounted read-only as a directory; `registry.json` `root:10001 0440`, hashes only |
| Network | `127.0.0.1:${CHRONOS_BIND_PORT}` publish; dedicated bridge without masquerade plus host egress guard; Tailscale Serve HTTPS (default port 8443) after approval |
| Limits | Memory 6 GiB, 4 CPUs, 512 PIDs, 8 concurrent requests (defaults; externalized) |
| Health | `/healthz`, `/readyz` on loopback; container healthcheck on `/readyz` |

## 1. Host preparation (Owner, root)

```bash
install -d -m 0700 -o root -g root /var/lib/eternal/chronos-graph /var/lib/eternal/chronos-graph/backups
install -d -m 0700 -o 10001 -g 10001 /var/lib/eternal/chronos-graph/data
install -d -m 0755 -o root -g root /etc/eternal
install -m 0600 -o root -g root deployments/chronos-graph/service.env.example /etc/eternal/chronos-graph.env
install -m 0600 -o root -g root deployments/chronos-graph/admission.template.json /etc/eternal/chronos-graph.admission.json
```

Edit both files: set `ETERNAL_HOST_ID` to `hostname`, keep paths on a local filesystem, record billing evidence and the Owner decision. Check capacity with `bin/eternalctl chronos-graph preflight --build` (25 GiB free in the Docker root by default; the upstream image measured 10.4 GB expanded).

## 2. Build the pinned artifact (needs `build` admission and approved download destinations)

```bash
bin/eternalctl chronos-graph build
```

The command fetches exactly the pinned commit, refuses a Dockerfile whose base digest or runtime contract changed, builds with `MODEL_REVISION`, labels the image, records its image ID and schema migration set in `state.json` and prints the image ID. Add that ID to `artifact.approvedImageIds` after review. No registry is used.

## 3. Credentials (needs `credentials` admission)

Generate each token in a network-less container from the built image. The token is printed once; give it to the client through a secret store and pass only its hash to Eternal:

```bash
docker run --rm --network none --entrypoint context-store-remote eternal/chronos-graph:6f9ed86f2b15 credential-generate
bin/eternalctl chronos-graph credentials init --project eternal-synthetic
bin/eternalctl chronos-graph credentials add --id client-a --principal opencode-a \
  --project eternal-synthetic --expires-at 2027-03-31T00:00:00+00:00   # reads the SHA-256 from stdin
```

Every change writes a temporary file in the same directory, fsyncs, sets `root:10001 0440` and renames it over `registry.json`; the running service applies revocation on the next request. Use `credentials revoke --id` for immediate denial and `credentials remove --id` for cleanup. An invalid registry makes every request fail with 401 and readiness 503 (upstream behaviour).

## 4. Start (needs `start` admission)

```bash
bin/eternalctl chronos-graph egress-guard apply     # root; Admission action: start; re-run after every reboot
bin/eternalctl chronos-graph preflight
bin/eternalctl chronos-graph start --image sha256:<admitted-image-id>
bin/eternalctl chronos-graph status
```

`start` verifies that the local tag resolves to the admitted image ID, runs `docker compose up --no-build --pull never`, confirms the running container uses that image (otherwise it stops it) and waits for `/readyz`.

## 5. Private ingress (Owner-gated manual operation)

Before ingress approval, record the approved exact `host:port` values in `/etc/eternal/chronos-graph.env` as `CHRONOS_INGRESS_HOSTS` (comma-separated, with no wildcard). Eternal passes these configured values both to the upstream service's allowed-host setting and to `ingress check`, which compares them with the Tailscale Serve mapping. Since the service was started in step 4, obtain Owner approval for a restart and a passing `admission-check --action restart`, then restart the service so its allowed-host setting takes effect before exposure:

```bash
bin/eternalctl chronos-graph admission-check --action restart
bin/eternalctl chronos-graph restart
```

Then obtain Owner approval for the exact private ingress and a passing `admission-check --action ingress` before exposure. The ingress admission check is an explicit decision check; `ingress plan` and `ingress check` are read-only and do not evaluate or enforce admission. Eternal does not run or control the manual Tailscale Serve command. Funnel remains prohibited.

```bash
bin/eternalctl chronos-graph admission-check --action ingress
bin/eternalctl chronos-graph ingress plan    # prints: tailscale serve --bg --https=8443 http://127.0.0.1:8765
# Only after Owner approval and a passing ingress admission check, the Owner runs the printed command manually.
bin/eternalctl chronos-graph ingress check
```

Clients use `https://<node>.<tailnet>.ts.net:8443/mcp` with TLS verification and `Authorization: Bearer` from their environment. For OpenCode 2.4.2 use the upstream `mcp.servers` form with `oauth: false` and `protocol: "legacy"`. Client configuration belongs to dotfiles-ai and is not changed here.

## Backup and restore

```bash
bin/eternalctl chronos-graph backup --label daily
bin/eternalctl chronos-graph verify-backup /var/lib/eternal/chronos-graph/backups/<file>.db
```

While running, the upstream `context-store-remote backup` command uses the SQLite online backup API inside the container. When stopped, Eternal uses the same API offline. Each backup is `root 0600` with a manifest (SHA-256, size, applied migrations, source image). An integrity check runs on the copy.

Restore is a separate, Owner-approved recovery workflow. It has distinct checks; none alone proves that the restored memory contents are usable:

1. `verify-backup` checks the manifest, checksum, database integrity and recorded schema.
2. `restore` (`restore` admission action) creates a copy in an empty, isolated target outside the live data directory, backup directory and Git tree.
3. `restore-check` (also `restore` admission action) starts the selected admitted artifact against that copy with `--network none`, waits for the container health state, and stops/cleans up the check container.
4. Actual synthetic-memory search/content verification is a separate test. `restore-check` does not run an MCP client or verify memory contents, and its temporary container is stopped and removed; a client cannot connect to it after the command returns.
5. Switching `CHRONOS_DATA_DIR` to the prepared copy is a separate explicit Owner action, after the required validation and approval. Retain the previous directory for non-destructive rollback.

The current Eternal CLI has no command that performs the separate MCP content check against the isolated restore container. Do not claim that check passed or invent a command. If content verification is required, use a separately approved isolated procedure; otherwise record it as `NOT_VERIFIED` and do not treat the restore as a proven recovery. This residual recovery-verification gap does not, by itself, prevent the initial synthetic-data Pilot; it does not establish recovery readiness or authorize real data.

Restore never touches the live directory:

```bash
bin/eternalctl chronos-graph restore --backup <file>.db --target-dir /var/lib/eternal/chronos-graph/restore-<date>
bin/eternalctl chronos-graph restore-check --target-dir /var/lib/eternal/chronos-graph/restore-<date>
```

`restore` refuses a non-empty or unsafe target, a checksum mismatch and a backup whose schema is newer than the current artifact. It sets `10001:10001`, `0600`/`0700`. `restore-check` validates the selected image/schema and target, then starts the immutable image with `--network none`, waits for health and cleans up the container. Successful readiness is not evidence that `memory_search` can retrieve the expected content.

## Upgrade and rollback

```bash
bin/eternalctl chronos-graph upgrade --image sha256:<new-admitted-id>
bin/eternalctl chronos-graph rollback
```

`upgrade` takes a pre-upgrade backup, stops, starts the new image and waits for readiness. `rollback` takes a fresh backup and compares its applied migrations with the previous artifact. Migrations are forward-only: if they differ, rollback is refused and the pre-upgrade backup must be restored together with the previous artifact.

## Failure handling

| Symptom | Meaning | Action |
| --- | --- | --- |
| `preflight` egress guard FAIL | Rules missing (for example after reboot) | `egress-guard apply`, then `start` |
| `/readyz` 503 | Registry invalid, storage unavailable or still initializing | Check `credentials validate`, data directory permissions, container logs |
| Tool `timeout` on `memory_save` | Outcome unknown; work continues | Do not retry blindly; search first |
| Tool `busy` | Concurrency limit reached | Client backoff |
| Exit code 2 at start | Upstream startup check failed (message names the check) | Fix configuration; do not weaken checks |
| Container OOM or SIGKILL | A memory may lack graph edges or vectors | Investigate; keep `stop_grace_period` above the upstream budget |

## Local pilot tooling (2026-12-12)

The synthetic-data Local Pilot completed Stages D-0 through D-5 on operator hardware; results are recorded in the [evidence record](../evidence/chronosgraph-local-pilot-2026-12-12.md). Reusable additions produced from that pilot:

- [Host setup](chronos-graph-host-setup.md): baseline capture plus rootful/rootless Docker coexistence (host-local settings; examples only).
- [Recovery runbook](chronos-graph-recovery.md): interrupt/resume procedures for build, credentials, readiness, egress guard, backup and restore.
- `scripts/acceptance/chronosgraph_mcp.py`: reusable offline-capable MCP acceptance client (health, denial paths, initialize, stateless, tool set, cross-project refusal, save/search with explicit write consent). Run it only on the admitted artifact with an approved credential; the pilot's runs were owner-executed.
- `scripts/acceptance/chronosgraph_restore.py`: verifies restored memory content and memory id in an isolated container, complementing `restore-check`, which only proves readiness.

Nothing in this section replaces admission: save/search runs against a live service and restore operations still require their Owner-approved actions.

Corrected execution contract (2026-12-12, after the pilot): the two scripts were corrected against the pinned upstream contract (chronos-graph v3.3.1). The pilot stages were **not** re-run; the evidence record remains a fixed historical record. The operative contracts are:

- `chronosgraph_mcp.py` — save success is judged only on the upstream save response shape (`{"saved": N, "results": [...]}`: HTTP 200, JSON-RPC 2.0 with a matching response id, `isError` false, `saved == 1`); the memory id is recorded only from an independent client's search (exactly one exact-content match carrying a `memory_id`). The project is restricted to `eternal-synthetic`; `--allow-write` and `--resume-marker` are mutually exclusive; the save runs only after the read-only gates pass, with the marker persisted and a duplicate-marker search beforehand, then exactly one attempt and no retry. Save outcomes use the classes NOT_ATTEMPTED / ATTEMPTED / CONFIRMED / REJECTED / UNKNOWN_OUTCOME; tool errors without a non-write guarantee (`timeout`, `internal_error`) are unknown outcomes, never retried. Default HTTP timeout is 45 s (the upstream request budget is 30 s). The token file must be a 0600 regular file owned by the invoking user; evidence directories are 0700 and their files 0600 (atomic writes with fsync); server response text is never copied into evidence.
- `chronosgraph_restore.py` — the in-container probe is invoked with both `--token-stdin` and `--probe-stdin` (token and probe payload travel over stdin only). The container is created with the proven D-5 runtime flags (`--user 10001:10001`, no network, `--pull never`, read-only root, `--tmpfs /tmp:rw,nosuid,nodev,size=1g`, dropped capabilities, `no-new-privileges:true`, memory/swap/CPU/PID limits, `--stop-timeout 60`, `-e REMOTE_ALLOWED_HOSTS='127.0.0.1:*'`, `--mount` bind forms without implicit directory creation). It uses the same host-local configuration and non-blocking `<CHRONOS_STATE_DIR>/.eternalctl.lock` as `eternalctl` for the entire admission, backup/artifact/schema/credential/isolation verification, container, MCP probe and cleanup sequence. CLI paths must match the configured `CHRONOS_DATA_DIR`, `CHRONOS_BACKUP_DIR` and `CHRONOS_CREDENTIALS_DIR`. Admission and backup verification are delegated to eternalctl without re-entering a lock-taking operation; eternalctl's internal restore preflight validates the recorded artifact, schema and Credential Registry. Docker is invoked only as `/usr/bin/docker` with the rootful socket and sanitized environment; an unexpected Docker root, rootless daemon or incomplete identity is refused. A running container mounting the restore directory or any ancestor/descendant path is treated as a competing writer. The script captures the full container ID at create time, confirms ownership by Inspect before probing or removing it, stops gracefully before removal, and never removes a container without captured ownership evidence. A cleanup failure is always FAIL and preserves the backup, restored database and evidence.

## Accepted upstream limitations

Single project per credential and no OAuth; `memory_save` responses include the embedding; the image is large because `uv.lock` resolves CUDA-enabled torch; library loggers created after startup may bypass the log boundary until restart; the reviewed `mcp==1.29.0` advisory mitigations apply to this artifact only. Re-review all of them before admitting real data.
