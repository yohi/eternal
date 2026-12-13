# ChronosGraph Local Pilot Evidence (Stages D-0 through D-5)

This record documents the ChronosGraph Local Pilot that the Human Owner executed on the pilot host between 2026-12-11 and 2026-12-12 JST. It consolidates the owner-reported results into a permanent, sanitized evidence record for reuse in future redeployments, incident recovery, Cloudflare MCP Portal integration planning and the Nexus pilot.

> [!IMPORTANT]
> Synthetic data only. This is a record of what was observed, not an authorization for any live operation. Values marked as examples are host-local and must not be applied to other environments without review.

## Evidence classification

| Class | Meaning in this document |
| --- | --- |
| `OWNER_REPORTED` | Execution result the Human Owner performed and shared (chat transcript); the consolidation agent did not re-run it |
| `DIRECTLY_VERIFIED` | Original evidence re-checked by the consolidation agent within its permissions |
| `NOT_VERIFIED` | Original evidence existed but was not re-checked (for example, root-only files) |
| `NOT_RUN` | Not executed during the pilot |
| `FAILED` | An observed failure |

Local artifacts consulted for `DIRECTLY_VERIFIED` checks:

- `$HOME/eternal-docker-baseline-<suffix>/` (Docker coexistence baseline captures)
- `$HOME/eternal-d1-<suffix>/` (build-time rootless preservation captures)

Root-owned runtime state under `/var/lib/eternal/chronos-graph/` (including `state.json`, `d4-evidence/` and `d5-evidence/`) was not readable by the consolidation agent, so those results remain `OWNER_REPORTED` in this record. Permissions were not modified and `sudo` was not used to read them.

## 1. Purpose and scope

- Objective: run the merged ChronosGraph Stage D runbook end to end on operator-owned hardware with synthetic data only — host preflight, rootful Docker coexistence, artifact build, runtime preparation, service start, egress-guard effectiveness, MCP functional acceptance and backup/restore.
- In scope: one host, one service instance, one synthetic project, two client credentials from one principal.
- Out of scope for the pilot: real data, external ingress through Home GW / Cloudflare, host restart recovery, off-site backup media, multi-principal isolation, non-synthetic admission.

## 2. Fixed identity

```yaml
repository: yohi/eternal
pilot_eternal_commit: 8766fd0505d1a34a0f3fb63a4a2055243a3d9a85   # master at pilot start; identical to the master used at consolidation time

service: chronos-graph
version: v3.3.1
repository: yohi/chronos-graph
source_commit: 6f9ed86f2b157e8cfb86287934b458a36624f26f

artifact:
  image_id: sha256:dc763d6b2fa685cdb9369ab56b5e8dcbe15b4974fb5dd21bd1d6a8d577a09e09
  image_tag: eternal/chronos-graph:6f9ed86f2b15
  image_size_bytes: 10439760895
  runtime_user: "10001:10001"
  entrypoint: context-store-remote

embedding:
  model: cl-nagoya/ruri-v3-310m
  revision: 18b60fb8c2b9df296fb4212bb7d23ef94e579cd3
  dimension: 768
  execution: local_cpu

schema_versions:
  - 0000_system.sql
  - 0001_initial.sql
  - 0002_graph.sql
  - 0003_graph_sync_outbox.sql

environment: pilot-synthetic
```

## 3. Host environment (`OWNER_REPORTED`)

| Item | Value |
| --- | --- |
| OS | Ubuntu Server 26.04.1 LTS |
| CPU | Intel Core Ultra 7 270K Plus, 24 CPUs |
| Memory recognized | ~60 GiB |
| Local filesystem | ext4 |
| Free capacity at pilot start | ~169 GiB |
| Existing rootless Docker | 29.6.2 (57 containers existed; 15 running; must be preserved) |
| Outbound reachability from the service path | Home GW, Cloudflare and Tailscale connectivity NOT_VERIFIED during the pilot |

D-0 verdict: `COMPLETED_WITH_LIMITATIONS`. `make test` reported 213 tests with 4 skipped and `make test-root` 4 passed (root tests executed inside an isolated container of the existing rootless Docker). `ruff` and `markdownlint-cli2` were not installed on the host and were not run there.

## 4. Rootful / rootless Docker coexistence (`OWNER_REPORTED`)

Existing evidence captured before and after each change; the consolidation agent diffed both capture sets and found them identical (`DIRECTLY_VERIFIED`, see §4.3).

### 4.1 Installed components

| Component | Rootful | Rootless (existing) |
| --- | --- | --- |
| Docker | 29.10.2 | 29.6.2 |
| containerd | 2.4.3 | (unchanged) |
| Compose | 5.8.1 | (n/a) |
| buildx | 0.39.1 | (n/a) |
| Data root | `/var/lib/docker` | `/home/<user>/.local/share/docker` |
| Socket | `/var/run/docker.sock` | `/run/user/1000/docker.sock` |
| Boot autostart | disabled | unchanged |

### 4.2 Rootful daemon settings (host-local example — not portable defaults)

```json
{
  "firewall-backend": "iptables",
  "iptables": true,
  "ip6tables": true,
  "ip-forward-no-drop": true,
  "bip": "10.240.0.1/24",
  "default-address-pools": [
    { "base": "10.241.0.0/16", "size": 24 }
  ]
}
```

The ChronosGraph dedicated bridge subnet (`172.31.250.0/29`) is the value already documented in [service.env.example](../../deployments/chronos-graph/service.env.example). The `bip` and address-pool values were chosen to avoid overlaps observed on this host; every new environment must re-check its own overlaps.

### 4.3 Preservation evidence

```yaml
running_containers_before: 15        # OWNER_REPORTED (identical count in captures)
rootless_running_diff_baseline: identical  # DIRECTLY_VERIFIED: diff of rootless-running.before vs .after
rootless_running_diff_d1_build: identical   # DIRECTLY_VERIFIED: diff of rootless.before vs rootless.after
container_identity_and_restart_state: unchanged  # OWNER_REPORTED (full capture diff)
```

### 4.4 Contracts honored

- The rootless environment was not modified.
- The rootful daemon was addressed by an explicit socket (`DOCKER_HOST=unix:///var/run/docker.sock`) with a trusted system `PATH` and a cleared `DOCKER_CONTEXT`/`DOCKER_CONFIG`.
- `DOCKER-USER` remained the first `FORWARD` jump and the existing libvirt rules (including IPv6) were preserved.
- No `docker system prune` or cache/volume/image cleanup was performed.
- Rootful autostart was disabled for the pilot; host-restart recovery is NOT_VERIFIED.

## 5. D-1 Artifact Build

Verdict: `PASS` (`OWNER_REPORTED`; rootless preservation `DIRECTLY_VERIFIED` per §4.3).

- A controlled copy from the pinned Eternal commit was placed for root-managed execution; the repository working tree was not run as root.
- The artifact was built from the pinned source commit with the pinned base digest, `uv.lock`, `MODEL_REVISION` and the upstream Dockerfile unchanged.
- The built image ID, runtime user, entrypoint, labels and Eternal artifact state were confirmed (`OWNER_REPORTED`).
- Rootless containers showed no change across the build (`DIRECTLY_VERIFIED` above).
- Free capacity: ~168 GiB before, ~135 GiB after (~33 GiB consumed).
- No rootful service start was performed during this stage.
- Build completed: 2026-12-12 00:37:43 JST.
- Build-time network access reached the public artifact sources (GitHub, Docker Hub and its CDN, PyPI / `files.pythonhosted.org`, Hugging Face Hub and its CDN). No paid fallback, metered service or new paid contract was approved.
- Byte-exact rebuild reproducibility and actual billing statements: NOT_VERIFIED.

## 6. D-2 Runtime Preparation

Verdict: `PASS` (`OWNER_REPORTED`).

- Artifact admission registration succeeded; the build approval period ended.
- Runtime storage preparation succeeded; a synthetic credential was generated and registered; the credential registry schema validated.
- Runtime preflight: 21 PASS, 2 DEFERRED. Both deferrals originated from the not-yet-applied egress guard; they were resolved in D-3 after `egress-guard apply`.
- Service start remained unapproved at the end of this stage and the pilot stopped there.

Runtime directory state:

| Path role | Owner | Mode |
| --- | --- | --- |
| state | `root:root` | `0700` |
| data | `10001:10001` | `0700` |
| backups | `root:root` | `0700` |
| credential directory | `root:10001` | `0750` |
| credential registry (`registry.json`) | `root:10001` | `0440` |
| admission record | `root:root` | `0600` |

Synthetic credential scope (`OWNER_REPORTED`; token material never recorded in this document):

```yaml
project: eternal-synthetic
principal: local-pilot
tools: [memory_save, memory_search]
expires_at: 2027-01-10T15:46:01+00:00
```

The raw token is stored in a root-only `0600` file on the pilot host. Tokens and credential hashes are not read or quoted in this record.

## 7. D-3 Service Start

Verdict: `PASS` (`OWNER_REPORTED`).

```yaml
container_id: 7bc7b9e170fe
endpoint: http://127.0.0.1:8765/mcp
healthz: 200
readyz: 200
egress_guard: PASS
runtime_preflight: ALL_PASS

runtime:
  user: "10001:10001"
  readonly_root: true
  capabilities_dropped: ALL
  no_new_privileges: true
  memory_limit: 6GiB
  cpu_limit: 4
  pids_limit: 512
  restart_policy: "no"
  ipv6_enabled: false
  masquerade_enabled: false

network:
  bridge: br-eternal-cg
  subnet: 172.31.250.0/29   # example value from service.env.example
  binding: loopback_only
```

## 8. Egress-guard effectiveness (`OWNER_REPORTED`)

Both probe directions observed a TCP timeout **and** a matching DROP counter increase (`INPUT` for host-bound, `DOCKER-USER` for forwarded), which is stronger evidence than either alone:

```yaml
host_bound_ipv4_tcp:
  result: TIMEOUT
  input_drop_counter_delta: 2
forwarded_ipv4_tcp:
  result: TIMEOUT
  docker_user_drop_counter_delta: 2
rootless_container_preservation: PASS
```

Scope limits: DNS, UDP and IPv6 egress paths were not separately exercised; the guard is rule-based and not persistent across host reboots.

## 9. D-4 MCP Functional Acceptance

Verdict: 13/13 PASS (`OWNER_REPORTED`; evidence JSON in `/var/lib/eternal/chronos-graph/d4-evidence/result.json`, not read by the consolidation agent — `NOT_VERIFIED` at consolidation time).

| Test | Description |
| --- | --- |
| T01 | Health and readiness |
| T02 | Missing token rejected (401) |
| T03 | Invalid token rejected (401) |
| T04 | Unapproved Host rejected (421) |
| T05 | Unapproved Origin rejected (403) |
| T06 | MCP initialization |
| T07 | Stateless MCP responses |
| T08 | Exact tool set (`memory_save`, `memory_search`) |
| T09 | Cross-project access rejected (`project_not_authorized`) |
| T10 | Synthetic memory saved (exactly once) |
| T11 | Independent client retrieved the exact memory |
| T12 | Final health and readiness |
| T13 | Token and the complete marker absent from retained logs |

```yaml
memory:
  project: eternal-synthetic
  saved: 1
  exact_matches: 1
  memory_id: 752bc887-c083-4b1e-8ebb-fdab1f1df943

performance:
  save_latency_ms: 17008.21
  search_latency_ms: 12098.24
  container_memory_mib_after_test: 692.4
  container_memory_limit: 6GiB

final:
  healthz: 200
  readyz: 200
  egress_guard: PASS
```

Acceptance boundary: D-4 used two independent MCP clients that both initialized with the same credential. It did not prove full isolation across multiple principals, an OpenCode live connection, or persistence across restarts. T13 proves the raw token and the complete synthetic marker were absent from retained logs; it does not prove all sanitization cases under every failure path.

## 10. D-5 Backup / Restore

Verdict: `PASS` (`OWNER_REPORTED`; evidence under `/var/lib/eternal/chronos-graph/d5-evidence/`, not read by the consolidation agent — `NOT_VERIFIED` at consolidation time).

```yaml
database_permission_correction:
  before: "0644"
  after: "0600"
  result: PASS

backup:
  file: chronos-20261211T160805Z-d5.db
  bytes: 122880
  method: online-upstream
  created_at: 2026-12-11T16:08:06+00:00
  sha256: 6a7e198e5ba0c59843c2654006f7db43da85afbae7f9b7dfa4dc6c5274445e4d
  source_image_id: sha256:dc763d6b2fa685cdb9369ab56b5e8dcbe15b4974fb5dd21bd1d6a8d577a09e09
  integrity: PASS
  schema_match: PASS

restore:
  isolated: true
  initial_byte_identity: PASS
  storage_permissions: PASS
  native_restore_check: PASS
  mcp_initialize: PASS
  memory_search: PASS
  exact_matches: 1
  memory_id: 752bc887-c083-4b1e-8ebb-fdab1f1df943
  search_latency_ms: 15488.06
  restore_admission: DENY   # the restore-check tool path is not the restore admission action; see note below

preservation:
  live_container_restarted: false
  live_container_replaced: false
  isolated_containers_removed: true

final:
  healthz: 200
  readyz: 200
  runtime_preflight: ALL_PASS
  egress_guard: PASS
  start_admission: ADMIT
```

Notes:

- `restore_admission: DENY` in the final block is the recorded diagnostic result from the shared transcript (the pilot record did not include the denial reason). No admission change was made during the pilot; admission records must not be modified implicitly by acceptance tooling.
- The restore used an isolated directory and an isolated `--network none` container from the fixed image ID; no host port was published and the live container was never stopped or replaced. Only the containers created by the restore flow were removed afterwards.
- Content verification searched the restored memory (exact content and `memory_id` match, 1 exact match). One writer per database was preserved throughout.
- Off-host (separate media) backup: NOT_RUN. The backup remains only on the pilot host's disk.

## 11. Interruption and resume episode

During D-5 the first script execution stopped because a previous run had already created the `d5-evidence` directory. This was the intended safety check protecting existing evidence, not a defect. The owner re-used the already-created backup, restarted from integrity verification and completed the remaining steps. Both the protection behavior and the resume-from-verification flow are now encoded in the recovery runbook and the acceptance scripts. See [the recovery runbook](../operations/chronos-graph-recovery.md).

## 12. Cost policy application during the pilot

- Applicable policy: [policies/cost-policy.yaml](../../policies/cost-policy.yaml) (fixed budget USD 5/month, no variable billing, no paid fallback, unknown billing denies).
- What the policy covered in practice: the build-time downloads (`chronos_build_downloads`), `host_compute`, the artifact build and the synthetic-data runtime start. All were admitted against owner-approved evidence with `public=false` and `funnel=false`.
- What the pilot did not touch: Tailscale/Cloudflare ingress billing evidence, any subscription, paid fallback or metered service.
- Cost boundaries of this record: no billing statement or invoice was inspected. "No charge" claims were owner-verified against the applicable free-plan conditions at the time of the build; metered billing behavior of public downloads and any future condition changes remain a permanent review obligation before each new build.

## 13. Not verified / NOT_RUN

| Item | Status |
| --- | --- |
| Byte-exact rebuild reproducibility of the artifact | NOT_VERIFIED |
| Actual billing statements for build-time downloads | NOT_VERIFIED |
| DNS/UDP/IPv6 egress-blocking effect | NOT_RUN |
| Host restart recovery (Docker/egress guard/service) | NOT_RUN |
| Off-host backup media retention | NOT_RUN |
| Multi-principal isolation, OpenCode live client, `Claude Code` client | NOT_RUN |
| Persistence across service restart under the pilot admission | NOT_RUN (same schema/credential, restart not exercised) |
| Root-owned runtime state files re-read at consolidation | NOT_VERIFIED (permission-denied; left untouched) |

## 14. Residual issues

Tracked after the pilot (see the consolidated tracking issue and the `database-permission` issue referenced from [Issue #2](https://github.com/yohi/eternal/issues/2)):

| ID | Issue | Disposition |
| --- | --- | --- |
| F-001 | New SQLite database may be created with `0644` (existing DB corrected to `0600`; creation behavior unverified) | Permanent fix tracked as a dedicated issue |
| F-002 | Online backup lacks an explicit timeout | Backlog |
| F-003 | Native restore check lacks resource limits on its container | Backlog |
| F-004 | Native restore check does not verify memory content | Addressed by the restore acceptance script (offline asset; not yet run against a live restore) |
| F-005 | No documented interrupt/resume procedures | Addressed by the recovery runbook and scripts |
| F-006 | MCP save/search latency (single-sample) | Performance-improvement candidate |
| F-007 | Home-GW private ingress not supported yet | Next phase |
| F-008 | Host restart recovery not proven | Operations issue |
| F-009 | No off-host backup | Operations issue |

Latency values are single samples (save ~17 s, search ~12 s, restore-check search ~15.5 s); the cause is not established and the embedding path is not assumed.

## 15. Pilot completion verdict

`COMPLETED` for the authorized synthetic-data Local Pilot scope (D-0 through D-5). ChronosGraph Stage D remains open for the remaining production-readiness items listed above. The pilot establishes the first admitted artifact (`sha256:dc763d6b…`) and a reproducible operational path; it does not establish recovery readiness, restart recovery, external ingress or real-data admission.
