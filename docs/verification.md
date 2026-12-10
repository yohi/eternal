# Verification Record

Offline evidence for the Eternal deployment definitions. Result values: `OBSERVED` (ran and passed), `NOT_RUN` (not executed, with reason), `BLOCKED` (cannot run without a missing authorization or prerequisite). Fixture and static results are not live evidence; see [SPEC §3.5](../SPEC.md#35-verification-and-rollout).

Repository state: branch `feat/issue-2-hosting-platform` from baseline `f87fb57f4995ab2617315a1182d0464cffc0b07e`. Environment: developer workstation (Linux, Docker Engine 29.6.2, Compose 5.5.1, Python 3.15 for unprivileged tests; Python 3.12 in the root-mode container). This is not the target host.

## Offline checks

| Check | Result | Evidence |
| --- | --- | --- |
| Cost policy parses, matches enforced invariants, is unchanged; relaxed or unparsable policy denies admission | OBSERVED | `tests/test_policy_config.py` |
| Admission denies unknown/variable billing, unapproved fixed subscriptions, over-budget totals, policy-denied providers, Cloudflare Tunnel for Nexus, wrong host/environment, unlisted action/artifact/commit, non-synthetic data, Funnel/public exposure, unapproved build downloads; templates deny by default | OBSERVED | `tests/test_policy_config.py`, `tests/test_nexus.py` |
| Host configuration parser refuses unknown keys (including `NEXUS_*`), duplicates, shell expansion, missing keys, invalid values, overlapping state paths, wildcard ingress hosts, non-loopback Ollama, raised limits | OBSERVED | `tests/test_policy_config.py`, `tests/test_chronos.py`, `tests/test_nexus.py` |
| ChronosGraph Compose effective config: UID 10001, read-only root, tmpfs, cap drop, no-new-privileges, `pull_policy: never`, loopback-only publish, directory-mounted read-only credentials, bind mounts without host-path creation, no Docker socket, masquerade disabled, 60 s stop grace, `on-failure:3`, limits, json-file rotation, `/readyz` healthcheck; missing variables fail | OBSERVED | `tests/test_static.py` via `docker compose config` |
| ChronosGraph preflight: permissions/ownership, local filesystem, capacity (run and build), registry schema/permissions/dummy hash/active credential, egress guard rules, host identity | OBSERVED | `tests/test_chronos.py` |
| ChronosGraph start verifies admitted image ID before and after start, stops on mismatch, waits for readiness, reports not-ready without rollback; stop needs no admission | OBSERVED | `tests/test_chronos.py` (fake Docker runner) |
| Credential registry: upstream schema rules, atomic replacement (new inode, `0440`), revoke/remove, raw token and invalid tools refused without modifying the file | OBSERVED | `tests/test_chronos.py` |
| Backup: offline SQLite backup API, online path through the upstream command, manifest with checksum and migrations, tamper detection, low-disk refusal | OBSERVED | `tests/test_chronos.py` (online path simulated) |
| Isolated restore: refuses live/nested/non-empty targets and newer schema; data verified in the copy | OBSERVED | `tests/test_chronos.py` |
| Schema-aware rollback: allowed for equal migrations, refused after a forward migration without starting anything | OBSERVED | `tests/test_chronos.py` |
| Real root ownership: registry `root:10001 0440` readable by UID 10001, full ChronosGraph preflight pass, backup `root 0600`, restore `10001:10001 0600/0700` | OBSERVED | `tests/test_root_mode.py` in `python:3.12-slim@sha256:5b5f…` with `--network none` |
| Nexus remote config matches upstream key set, paths outside clone, `committed` scope, empty origins, release- and commit-bound storage; runtime config local Ollama | OBSERVED | `tests/test_nexus.py` |
| Nexus unit hardening, `LANCEDB_LOG=off`, no `NEXUS_*`, exact writable paths, no `[Install]`; `systemd-analyze verify` reports no unit errors | OBSERVED | `tests/test_nexus.py` |
| Nexus token file validation and atomic `0600` writes; clone checks (approved commit, clean status, forbidden Git keys, exclude) on a real Git repository; storage binding mismatch; release tree digest; latched readiness aborts | OBSERVED | `tests/test_nexus.py` |
| Nexus permission model with a real service user (`runuser` probes: clone not writable, witness writable, `/usr/bin` not writable, `/etc/shadow` unreadable) | OBSERVED | `tests/test_root_mode.py` |
| Preflight reports missing `git`/`runuser` as failures instead of crashing | OBSERVED | Found by root-mode test, fixed, `tests/test_nexus.py` |
| No tokens, private keys, user-specific paths or state files tracked; no Docker socket mount, Funnel or Cloudflare Tunnel in deployment definitions; relative documentation links resolve | OBSERVED | `tests/test_static.py` |
| Python lint (ruff) and Markdown lint (markdownlint-cli2) | OBSERVED | `make lint` |

## Not run

| Check | Result | Reason |
| --- | --- | --- |
| ChronosGraph image build (`eternalctl chronos-graph build`) | NOT_RUN | Downloads ~3.5 GB from Docker Hub, PyPI and Hugging Face; build destinations are an admission item not yet approved |
| Nexus release build (`eternalctl nexus install-release`) | NOT_RUN | Downloads from Docker Hub, Debian and npm; same reason |
| Container start, `--network none` readiness, egress guard effect, Compose network creation with `dns: 127.0.0.1` | NOT_RUN | Needs a built artifact and host firewall changes on an authorized host |
| systemd start under the hardened unit (`IPAddressDeny`, `ProtectSystem=strict`, journald namespace) | NOT_RUN | Needs an authorized target host and installed release |
| Tailscale Serve mapping, Host header forwarding to ChronosGraph allow-list, TLS from clients | BLOCKED | Tailscale/DNS/ACL changes and plan billing evidence not authorized |
| Real client acceptance (OpenCode, Claude Code), credential lifecycle against a running service | BLOCKED | No credential issuance or client configuration authorized |
| Backup/restore and rollback against a real running ChronosGraph | NOT_RUN | No deployment |
| Target host capacity, filesystem type, UID/GID availability, Ollama model presence | BLOCKED | Target host not accessed |
| Billing/entitlement evidence for Tailscale and download destinations | BLOCKED | Owner evidence required; templates record `unknown` |

## Upstream evidence referenced, not re-run

ChronosGraph Stages A–C and the container checks in [remote-mcp.md §12](https://github.com/yohi/chronos-graph/blob/v3.3.1/docs/remote-mcp.md#12-verification-record); Nexus v3.0.0 publication workflow. Known open upstream items: ChronosGraph v3.3.1 SonarCloud scan failure (cause not established), [Nexus #392](https://github.com/yohi/nexus/issues/392), [#391](https://github.com/yohi/nexus/issues/391), [#393](https://github.com/yohi/nexus/issues/393).
