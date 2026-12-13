# Verification Record

Offline evidence for the Eternal deployment definitions. Historical records use `OBSERVED` (execution and success are supported by the cited evidence), `OBSERVED_FAIL` (an observed execution failed), `NOT_RUN` (not executed, with reason), `NOT_VERIFIED` (execution, result or tested identity cannot be established), and `BLOCKED` (a required authorization or prerequisite is missing). New records use `OBSERVED_PASS`, `OBSERVED_FAIL`, `NOT_RUN`, `NOT_VERIFIED`, `BLOCKED` and `NOT_APPLICABLE`. Fixture and static results are not live evidence; see [SPEC §3.5](../SPEC.md#35-verification-and-rollout).

## Historical Remote MCP provisioning checkpoint (before Host preparation)

The following retained checks were executed against a working tree on branch
`feat/remote-mcp-provisioning`, based on commit
`5574d875c0425b8caa8d80b8d09009b12b1d2056` with uncommitted changes. The exact
tested tree identity was not recorded. This historical checkpoint predates the
Host preparation implementation and does not describe PR #14's later heads or
the current correction. It verifies offline code and fixtures only, not live
Host, Cloudflare, TLS, credential or product deployment behavior.

```yaml
make_test:
  result: OBSERVED
  report: "328 passed, 4 root-mode tests skipped (332 tests run)"
  scope: "Working tree; includes Remote MCP manifest, plan, fixture apply/adopt, credential, read-only Cloudflare discovery and existing regression tests"
make_lint:
  result: OBSERVED
  report: "ruff and markdownlint-cli2 passed"
git_diff_check:
  result: OBSERVED
  report: "git diff --check exited 0"
live_host_apply: NOT_RUN
live_cloudflare_apply: NOT_RUN
chronosgraph_adopt: NOT_RUN
nexus_deployment: NOT_RUN
```

The Cloudflare discovery tests use a fake API requester; no live Cloudflare API
call was made. At this historical checkpoint, Host provisioning was not yet
implemented. The later status is recorded separately below. Cloudflare
mutation, TLS issuance/renewal, secure rollback/disable backend, runtime
billing admission, and effective Gateway/Access policy verification remain
unimplemented.

## Limited Host provisioning safety correction

The checks below apply to implementation commit
`ef04b60c11c2e53ce13caf36e23ffc83fb1aafae`, not to the earlier 328-test
checkpoint. The code, tests and capability/runbook updates were committed
there; this verification record is a subsequent documentation-only change.
The starting PR head was
`144d5994b25b20f9795d4c3ba1edffbb4aca0b3d`.

```yaml
tested_commit: ef04b60c11c2e53ce13caf36e23ffc83fb1aafae
targeted_regression_tests:
  result: OBSERVED_PASS
  command: "cd tests && PYTHONPATH=../lib python3 -m unittest test_ingress test_ingress_host -v"
  report: "39 tests passed"
make_test:
  result: OBSERVED_PASS
  command: "make test"
  report: "359 passed, 4 skipped"
make_lint:
  result: OBSERVED_PASS
  command: "make lint"
  report: "ruff and markdownlint-cli2 passed"
make_test_root:
  result: OBSERVED_PASS
  command: "make test-root"
  report: "4 root-mode tests passed in the pre-cached, network-less container"
git_diff_check:
  result: OBSERVED_PASS
  command: "git diff --check"
  report: "exit 0"
live_host_apply: NOT_RUN
live_cloudflare_api: NOT_RUN
origin_activation: NOT_RUN
credential_or_certificate_issuance: NOT_RUN
nexus_deployment: NOT_RUN
```

Target tests use fake runners, mocks and temporary fixtures. They confirm
fail-closed Target environment, admission, running image and loopback port
checks, as well as gateway-forwarding inhibition. They do not establish
real-Host identity, service readiness, Gateway policy effectiveness or
cross-Host evidence binding. The candidate manifest's existing `service.host`
value still needs reconciliation with the target's machine identity before a
real Target plan can pass. No Cloudflare API request or live Host operation
was performed. `policies/cost-policy.yaml` and the Nexus Cloudflare Tunnel
contract gate were not changed.

## Host Identity Evidence binding implementation

The checks below apply to implementation commit
`4576820bb8827187457af52c54edcb9783e76875`, on top of the approved
starting PR head `c98df6c4912a33bc595d13241ce990f35d822dc5`. Tests ran against
the exact tracked code tree committed there. This record is a later
documentation-only commit.

```yaml
tested_commit: 4576820bb8827187457af52c54edcb9783e76875
targeted_regression_tests:
  result: OBSERVED_PASS
  command: "cd tests && PYTHONPATH=../lib python3 -m unittest test_ingress test_ingress_host -v"
  report: "46 tests passed"
make_test:
  result: OBSERVED_PASS
  command: "make test"
  report: "366 passed, 4 skipped"
make_lint:
  result: OBSERVED_PASS
  command: "make lint"
  report: "Ruff and markdownlint-cli2 passed"
make_test_root:
  result: OBSERVED_PASS
  command: "make test-root"
  report: "4 tests passed in the pre-cached, network-none Python 3.12 container"
git_diff_check:
  result: OBSERVED_PASS
  command: "git diff --check"
  report: "exit 0"
host_identity:
  result: OBSERVED_PASS
  scope: "Logical hostId validation, legacy 40-hex commit refusal, physical machine-id/hostname/IP and SSH Host Key checks"
target_evidence:
  result: OBSERVED_PASS
  scope: "Strict canonical JSON, digest, manifest/host/artifact/container/listener/readiness binding, challenge and freshness"
gateway_binding:
  result: OBSERVED_PASS
  scope: "Owner-confirmed digest bound to current Gateway plan; stale/changed evidence, challenge, plan and expiry refused"
sonarcloud:
  previous_head: "OBSERVED_FAIL: SSRF taint finding on manifest-controlled port, execute() complexity, and two exception-test findings"
  correction: "Loopback readiness port is fixed and validated; CLI dispatch split into focused handlers; exception test setup moved outside assertRaises"
  current_head: NOT_RUN
forwarding_activation: BLOCKED
live_host_apply: NOT_RUN
isolated_host_apply: NOT_RUN
isolated_ssh_forwarding: NOT_RUN
origin_activation: NOT_RUN
cloudflare_api: NOT_RUN
credential_or_certificate_issuance: NOT_RUN
nexus_deployment: NOT_RUN
cost_policy_change: NOT_APPLICABLE
nexus_tunnel_contract_change: NOT_APPLICABLE
```

All Host and cross-Host tests use FakeRunner, mocks and fixtures. The target
readiness path is based on ChronosGraph v3.3.1's upstream `/readyz` contract.
No Host-specific Evidence was generated or committed. The owner-managed
transfer, live SSH Server Host Key observation, root-only file permissions,
real Target/Gateway identity, and Gateway policy effectiveness remain
`NOT_VERIFIED` on real Hosts. The read-only revalidation primitive does not
start forwarding; no trusted isolated execution boundary or forwarding Apply
path integrates it. Persistent and unattended forwarding remain `BLOCKED`.
The tracked `policies/cost-policy.yaml` is unchanged, and Nexus remains
`BLOCKED_BY_UPSTREAM_CONTRACT` for Cloudflare Tunnel.

## Execution identity and retained report

The retained aggregate offline-test report is in [PR #6](https://github.com/yohi/eternal/pull/6), the implementation PR immediately preceding this documentation PR. Its final head was `787c2998addf43162e57d075cd65887aeb47f04c`. The PR description reports `make test` as 105 OK with two root-only tests skipped, `make test-root` as 2 OK in a network-less container, and `make lint` as clean. Where the report does not establish a command's tested SHA, time, or result, the historical observation is recorded as `NOT_VERIFIED`; it is not evidence for the current PR #7 head.

The original command transcript, per-command execution timestamp and runner details were not retained. The report refers to the PR stack/top but does not provide an explicit tested SHA for each command; do not treat the PR head as a proven per-command `tested_commit`. The earlier baseline `f87fb57f4995ab2617315a1182d0464cffc0b07e` identifies the start of the implementation branch, not the commit tested by every observation.

```yaml
make_test:
  result: NOT_VERIFIED
  reported_result: "OBSERVED: PR #6 description reports 105 OK; two root-only tests skipped"
  tested_commit: NOT_VERIFIED
  reported_pr_head: 787c2998addf43162e57d075cd65887aeb47f04c
  executed_at: NOT_VERIFIED
  environment: NOT_VERIFIED
  evidence_source: "PR #6 description; no raw command log retained"
make_test_root:
  result: NOT_VERIFIED
  reported_result: "OBSERVED: PR #6 description reports 2 OK"
  tested_commit: NOT_VERIFIED
  reported_pr_head: 787c2998addf43162e57d075cd65887aeb47f04c
  executed_at: NOT_VERIFIED
  environment: "Network-less container; exact image and runner details NOT_VERIFIED"
  evidence_source: "PR #6 description; no raw command log retained"
make_lint:
  result: NOT_VERIFIED
  reported_result: "OBSERVED: PR #6 description reports clean"
  tested_commit: NOT_VERIFIED
  reported_pr_head: 787c2998addf43162e57d075cd65887aeb47f04c
  executed_at: NOT_VERIFIED
  environment: NOT_VERIFIED
  evidence_source: "PR #6 description; no raw command log retained"
```

The PR #6 check-run observation reports SonarCloud Code Analysis success and CodeRabbit skipped. Neither is a substitute for the command-level test report. PR #7's checks observed before this correction were also SonarCloud success and CodeRabbit skipped on its then-current head; they do not verify the documentation changes in this commit.

## Focused checks for the preceding documentation correction

These checks describe the preceding documentation correction only; they do not establish verification for later changes. No broad test suite, root-mode container, build, service, network, or credential/certificate generation was run for that correction.

```yaml
tested_commit: de0aec012e89567297e9a16e500cf7780c3c5aad
executed_at: "2026-12-11; precise command timestamps NOT_VERIFIED"
environment: "Linux 7.0.0-34-generic; Python 3.15.2; Docker Compose 5.5.1; systemd-analyze available"
make_test: "NOT_RUN; selected safe unit/static subsets only"
make_test_root: "NOT_RUN"
make_lint: "NOT_RUN; ruff and markdownlint-cli2 are not installed; no tools were installed"
cli_contract_alignment: "OBSERVED; CliWiringTests and ComposeContractTests: 7 passed"
admission_contract_alignment: "OBSERVED; test_policy_config: 26 passed; two selected Nexus AdmissionTests passed"
tls_contract_alignment: "OBSERVED; 5 selected Nexus render/unit/start-order/fail-closed tests passed; certificate-material generation and real-identity permission tests NOT_RUN"
restore_contract_alignment: "OBSERVED; 4 selected isolated restore/restore-check fixture tests passed; Docker was mocked"
documentation_links: "OBSERVED; relative targets and heading anchors checked in the 6 changed Markdown files"
git_diff_check: OBSERVED
secret_scan: "OBSERVED; changed diff checked for token-like values, private-key blocks and user-specific home paths"
evidence_source: "Commands run in this correction session; no raw external runner log"
```

## Focused checks for this correction

Only the selected checks below ran for this correction. The product/test source is based on the starting commit; the Compose expectation and documentation were changed in the working tree. No broad suite, root-mode container, or linter was run.

```yaml
tested_base_commit: d73012bb566931c56a87defd7843672c5cbfe868
executed_at: "2026-12-11; precise command timestamps NOT_VERIFIED"
selected_tests: "OBSERVED; test_static.PinTests.test_chronos_compose_disables_automatic_restart, test_static.ComposeContractTests.test_lifecycle_limits_and_logs, test_static.DocumentationLinkTests.test_relative_links_resolve, test_chronos.BackupRestoreTests.test_isolated_restore, test_chronos.BackupRestoreTests.test_restore_refuses_newer_schema, test_chronos.ConfigTests.test_allowed_hosts_composition, test_nexus.RenderTests.test_unit_hardening, test_nexus.RenderTests.test_tls_proxy_configuration_and_units_are_loopback_only (8 passed)"
documentation_links: "OBSERVED; test_static.DocumentationLinkTests.test_relative_links_resolve passed"
make_test: NOT_RUN
make_test_root: NOT_RUN
make_lint: NOT_RUN
evidence_source: "Commands run in this correction session; tests were executed against the working tree"
```

## Offline checks

| Check | Result | Evidence |
| --- | --- | --- |
| Cost policy parses, matches enforced invariants, is unchanged; relaxed or unparsable policy denies admission | OBSERVED | `test_policy_config`: 26 tests passed at the focused-check identity above. |
| Admission denies unknown/variable billing, unapproved fixed subscriptions, over-budget totals, policy-denied providers, Cloudflare Tunnel for Nexus, wrong host/environment, unlisted action/artifact/commit, non-synthetic data, Funnel/public exposure, unapproved build downloads; templates deny by default | NOT_VERIFIED | Related tests exist in `tests/test_policy_config.py` and `tests/test_nexus.py`; only `test_policy_config` and the two named Nexus admission tests in the focused-check record were run here. |
| Host configuration parser refuses unknown keys (including `NEXUS_*`), duplicates, shell expansion, missing keys, invalid values, overlapping state paths, wildcard ingress hosts, non-loopback Ollama, raised limits | NOT_VERIFIED | Tests exist in `tests/test_policy_config.py`, `tests/test_chronos.py` and `tests/test_nexus.py`; this full set was not run here. |
| ChronosGraph Compose effective config at the historical focused-check identity: UID 10001, read-only root, tmpfs, cap drop, no-new-privileges, `pull_policy: never`, loopback-only publish, directory-mounted read-only credentials, bind mounts without host-path creation, no Docker socket, masquerade disabled, 60 s stop grace, `on-failure:3`, limits, json-file rotation, `/readyz` healthcheck; missing variables fail | OBSERVED | `CliWiringTests` and `ComposeContractTests`: 7 passed at the focused-check identity above; Compose config was rendered locally, no containers were started. These settings, including the then-current restart policy, describe that historical commit, not the current definition. |
| Current ChronosGraph Compose restart policy disables automatic restarts | OBSERVED | `test_static.PinTests.test_chronos_compose_disables_automatic_restart` and `test_static.ComposeContractTests.test_lifecycle_limits_and_logs` passed in this correction; Compose config was rendered locally, no containers were started. |
| ChronosGraph preflight: permissions/ownership, local filesystem, capacity (run and build), registry schema/permissions/dummy hash/active credential, egress guard rules, host identity | NOT_VERIFIED | Tests exist in `tests/test_chronos.py`; the full set was not run here and the PR #6 aggregate does not identify a tested SHA or individual cases. |
| ChronosGraph start verifies admitted image ID before and after start, stops on mismatch, waits for readiness, reports not-ready without rollback; stop needs no admission | NOT_VERIFIED | Tests exist in `tests/test_chronos.py`; this behavior was not exercised in the focused checks, and PR #6 does not identify a tested SHA or individual cases. |
| Credential registry: upstream schema rules, atomic replacement (new inode, `0440`), revoke/remove, raw token and invalid tools refused without modifying the file | NOT_VERIFIED | Tests exist in `tests/test_chronos.py`; this behavior was not exercised in the focused checks, and PR #6 does not identify a tested SHA or individual cases. |
| Backup: offline SQLite backup API, online path through the upstream command, manifest with checksum and migrations, tamper detection, low-disk refusal | NOT_VERIFIED | Tests exist in `tests/test_chronos.py`; this behavior was not exercised in the focused checks, and PR #6 does not identify a tested SHA or individual cases. |
| Isolated restore fixture: rejects unsafe targets and checks the copied synthetic marker directly in SQLite | OBSERVED | Focused `test_isolated_restore` passed at `de0aec012e89567297e9a16e500cf7780c3c5aad` (see focused checks). This is a fixture assertion, not an MCP content query or live recovery. |
| Isolated restore rejects data with a schema newer than the selected artifact | OBSERVED | Focused `test_restore_refuses_newer_schema` passed in this correction; this fixture result is separate from `test_isolated_restore` and is not live recovery evidence. |
| `restore-check` fixture: selects an admitted immutable image, uses `--network none`, checks readiness and cleans up, including cleanup failures | OBSERVED | Four focused restore/cleanup tests passed at `de0aec012e89567297e9a16e500cf7780c3c5aad` (see focused checks). Docker is represented by the test runner; no live container was started. |
| Nexus TLS proxy config/unit rendering, systemd unit validation, proxy-start/probe/Nexus-start ordering, and fail-closed cleanup after probe or Nexus start failure | OBSERVED | Five focused Nexus tests passed at `de0aec012e89567297e9a16e500cf7780c3c5aad` (see focused checks); HTTPS and services were mocked, and the unit was validated locally rather than installed or started on a host. |
| Nexus CA/bundle parsing, exact file modes, and CA/key access with real service/proxy identities | NOT_VERIFIED | Tests exist in `tests/test_nexus.py` and `tests/test_root_mode.py`, but were not run in this correction. The retained PR #6 root-mode aggregate does not identify executed cases or tested SHA. |
| Live Nexus HTTPS trust, IP identity, Ollama model check and TLS Proxy service lifecycle | NOT_RUN | No certificate material was generated, no service was started and no live endpoint was contacted. |
| Nexus network admission conditions | OBSERVED | `test_policy_config` passed at `de0aec012e89567297e9a16e500cf7780c3c5aad`, including repository identity/evidence binding; `test_prepare_requires_approved_git_destination_before_clone` and `test_prepare_rejects_unapproved_git_destination` also passed. No live repository access was performed; `update-commit` network context was confirmed from implementation, not a dedicated regression test. |
| Schema-aware rollback: allowed for equal migrations, refused after a forward migration without starting anything | NOT_VERIFIED | Tests exist in `tests/test_chronos.py`; this behavior was not exercised in the focused checks, and PR #6 does not identify a tested SHA or individual cases. |
| Real root ownership: registry `root:10001 0440` readable by UID 10001, full ChronosGraph preflight pass, backup `root 0600`, restore `10001:10001 0600/0700` | NOT_VERIFIED | Root-mode tests exist; PR #6 reports 2 aggregate passes, but does not identify the executed cases or tested SHA. The Makefile pins `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016`; the retained report does not prove the exact run used that image. |
| Nexus remote config matches upstream key set, paths outside clone, `committed` scope, empty origins, release- and commit-bound storage; runtime config local Ollama | NOT_VERIFIED | Tests exist in `tests/test_nexus.py`; these checks were not run here, and PR #6 does not identify a tested SHA or individual cases. |
| Nexus unit hardening, `LANCEDB_LOG=off`, no `NEXUS_*`, exact writable paths, no `[Install]`; `systemd-analyze verify` reports no unit errors | NOT_VERIFIED | The focused checks ran `test_unit_passes_systemd_analyze`, but did not run the full hardening assertions. Broader results are not established by the PR #6 aggregate. |
| Nexus token file validation and atomic `0600` writes; clone checks (approved commit, clean status, forbidden Git keys, exclude) on a real Git repository; storage binding mismatch; release tree digest; latched readiness aborts | NOT_VERIFIED | Tests exist in `tests/test_nexus.py`; these checks were not run here, and PR #6 does not identify a tested SHA or individual cases. |
| Nexus permission model with a real service user (`runuser` probes: clone not writable, witness writable, `/usr/bin` not writable, `/etc/shadow` unreadable) | NOT_VERIFIED | `tests/test_root_mode.py` cases exist; PR #6 reports 2 aggregate passes, but does not identify the executed cases or tested SHA. |
| Preflight reports missing `git`/`runuser` as failures instead of crashing | NOT_VERIFIED | The historical fix and related tests are recorded, but they were not run in the focused checks and PR #6 does not identify a tested SHA or individual cases. |
| No tokens, private keys, user-specific paths or state files tracked; no Docker socket mount, Funnel or Cloudflare Tunnel in deployment definitions; relative documentation links resolve | NOT_VERIFIED | Relative links in the six changed Markdown files were checked here. The repository-wide static assertions were not run; PR #6 does not identify a tested SHA or individual cases. |
| Python lint (ruff) and Markdown lint (markdownlint-cli2) | NOT_VERIFIED | PR #6 reports aggregate `make lint` clean, but its tested SHA, tool versions and raw output were not retained; neither linter is installed in this environment. |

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
| MCP search/content verification against an isolated restored ChronosGraph instance | NOT_RUN | `restore-check` stops and removes its network-isolated container; no separate approved isolated MCP-client procedure was run. Its readiness result does not prove memory contents are searchable. |
| Owner-approved switch of the operational `CHRONOS_DATA_DIR` to restored data | NOT_RUN | No deployment or recovery switch was authorized or performed. |
| Target host capacity, filesystem type, UID/GID availability, Ollama model presence | BLOCKED | Target host not accessed |
| Billing/entitlement evidence for Tailscale and download destinations | BLOCKED | Owner evidence required; templates record `unknown` |

## Upstream evidence referenced, not re-run

ChronosGraph Stages A–C and the container checks in [remote-mcp.md §12](https://github.com/yohi/chronos-graph/blob/v3.3.1/docs/remote-mcp.md#12-verification-record); Nexus v3.0.0 publication workflow. Known open upstream items: ChronosGraph v3.3.1 SonarCloud scan failure (cause not established), [Nexus #392](https://github.com/yohi/nexus/issues/392), [#391](https://github.com/yohi/nexus/issues/391), [#393](https://github.com/yohi/nexus/issues/393).
