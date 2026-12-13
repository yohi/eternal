# ChronosGraph Recovery Runbook (Interrupted Operations)

Resume procedures for operations that stopped before completion. Principle: never re-run from the start by default; inspect what already exists, keep finished work, and resume at the exact unfinished point. Deleting evidence, backups, state or restored directories to make a re-run possible is prohibited. This runbook complements the [ChronosGraph operations runbook](chronos-graph.md) and the [host setup guide](chronos-graph-host-setup.md).

> [!IMPORTANT]
> Each resumed live operation still needs the same Owner authorization as the original one. Do not create, revoke or modify credentials or admission records as a shortcut for a stuck step.

## 0. General procedure

1. Stop; do not retry the failed command unchanged.
2. Inventory the existing state: `state.json` history, the state directory, existing backups and manifests, restore directories, evidence directories, admission record and (for build/start resume) the Docker images on the **rootful** daemon.
3. Classify the stop point against the appropriate section below.
4. Resume at that point only. A step that already succeeded is never re-executed "to be safe".
5. `memory_save` timeouts are "outcome unknown", not a confirmed failure: never retry a timed-out save blindly. First search for the marker and compare.

## 1. Build stopped midway

- The build fetches the source into `<CHRONOS_STATE_DIR>/build/<commit>` and then runs the Docker build. Check the rootful daemon's images and build cache: a partially built image has the tag but not the final ID.
- Resume: simply re-run `eternalctl chronos-graph build` in the same controlled environment. The fetcher deletes and re-creates the pinned-commit source directory itself; deleting it manually is not needed and must not be done outside the tool. This is the only step where re-running the command is a correct resume.
- Verify afterwards: image ID, labels (source commit, model revision, schema versions), state.json artifact entry, disk free space, and unchanged rootless containers. If the same failure repeats several times, stop and diagnose (build dependency reachability, disk, memory), do not loop retries.

## 2. Stopped before/after the artifact state record

- If the image exists and is labeled but `state.json` has no artifact entry for it: consider the build's final step not completed. Re-running the build re-runs `docker build` (layers are cached on the rootful daemon; expect a short rebuild) so the state record is (re)written. Do not hand-edit `state.json`.
- If the state record exists but the image was later removed: the record is stale. Do not reuse it; rebuild under Owner authorization.

## 3. Credential registry initialization stopped midway

- `credentials init` creates an empty registry; `credentials add` writes a new `registry.json` by atomic replacement. Check `bin/eternalctl chronos-graph credentials validate` and the file's owner/mode (`root:10001 0440`, directory `0750`).
- If a token was generated but not added (hash never entered): the token is unusable and cannot be recovered. Discard it and generate a new one only under a separate `credentials` authorization. Never reuse a partially registered token.
- Never re-run `credential-generate` "just to check" its output; the token prints once and should not be spread around.

## 4. Readiness failure after start

- `start` already performed admission and preflight and left the container running: do not blindly `restart`. Inspect `status`/`health` and container logs.
- `/readyz` 503: registry invalid (401 for all tokens), storage/permissions issue, or still initializing. Fix the configuration cause; a restart only after the cause is fixed and, if required, a separately approved `restart` admission.
- Exit code 2 at start: upstream startup check failed and named the check. Fix the named cause; do not weaken checks or re-run until the configuration is corrected.

## 5. Egress-guard verification failed

- After `egress-guard apply`, re-run the preflight check. If rules are missing (for example after a reboot), re-apply the guard, then re-verify `DOCKER-USER` ordering and that libvirt rules still exist.
- If DROP counters do not increase for the probes: stop and diagnose firewall state (rules replaced by another component, wrong bridge, daemon restart). Do not bypass the guard to make tests pass.

## 6. `memory_save` timeout — outcome unknown

- The save may or may not have committed. Do not retry it unchanged; a retry can duplicate or merge content (deduplication is similarity-based, not idempotent).
- Resume: `memory_search` for the exact marker. Exactly one match ⇒ completed. No match ⇒ the marker may still commit later while its slot is busy; wait, search again, and only then decide it failed. Record "outcome unknown — search confirmed one match" in evidence rather than "save failed".
- Outcome vocabulary of the acceptance script: NOT_ATTEMPTED / ATTEMPTED / CONFIRMED / REJECTED / UNKNOWN_OUTCOME. Upstream tool errors that guarantee no write (`forbidden`, `project_not_authorized`, `unknown_tool`, `invalid_arguments`, `busy`) are REJECTED; `timeout` and `internal_error` (and any transport failure or malformed response) stay UNKNOWN_OUTCOME and are never retried.

## 7. Backup file exists, manifest missing

- The backup command writes the database file with a manifest (SHA-256, size, applied migrations, source image). If the file exists without a manifest, treat the file as unverified: run integrity/hash checks out of place, but do not use it for restore.
- Resume path: `verify-backup <file>` (no admission) refuses tampered/incomplete files. If verification fails, leave the file in place and create a fresh backup under the backup authorization; never delete old backups to "clean up".

## 8. Backup and manifest exist (D-5 case)

- This is the normal starting point after a completed backup: proceed to restore with the existing file. `verify-backup` first, then `restore` (needs the `restore` admission) into a new empty target directory.
- Never regenerate the backup to "refresh" its timestamp; re-use is by design.
- The restore content-acceptance script (`scripts/acceptance/chronosgraph_restore.py`) reads the host-local `/etc/eternal/chronos-graph.env` configuration used by default by `eternalctl`; it does not expose a config-path override. Supplied live-data, backup and credential paths must match it. It holds the shared `<CHRONOS_STATE_DIR>/.eternalctl.lock` from admission through artifact/schema/registry/backup checks, container probe and cleanup; do not run another `eternalctl` operation concurrently. Admission and backup verification remain read-only eternalctl calls and do not reacquire the lock. Docker is pinned to `/usr/bin/docker`, `unix:///var/run/docker.sock`, and the documented trusted PATH; unknown or rootless daemon identity is refused. Before creating a container, the script verifies restore-directory isolation (including inode, hard-link and symlink checks) and refuses any running container with a mount that overlaps the target, including a mounted ancestor. An interrupted run resumes by re-running the verification steps; deleting evidence, the backup or the restored database to "make it pass" is prohibited.

## 9. Restore directory already created

- `restore` refuses a non-empty or unsafe target by design. If a previous `restore` stopped after creating its directory, use a **new** target directory name (per-incident) and leave the partial one for Owner review; deleting it counts as evidence deletion.

## 10. Restore check stopped midway / isolated container left behind

- `restore-check` creates, awaits and removes a container from the fixed image. If it was interrupted, a container with the tool's name may remain. Inspect it first (`docker ps -a` filtered by image and created timestamp); remove only a container you positively created (recorded name/ID), never "any unknown container by name". Stopping the live service container is prohibited.
- The live container must not be restarted or replaced by a restore check under any circumstances.

## 11. Evidence directory already exists (observed in the pilot)

- Acceptance scripts and pilots refuse to overwrite existing evidence. If a run stops because the evidence directory exists, do not delete it: choose a new evidence directory for the new run and analyze the old one separately. Re-running a verification (for example `verify-backup` or an M-restore content check) against already-existing artifacts is the correct resume; re-running a save is not.

## 12. Restore admission status left over

- Admission is data, not a lock: there is nothing to "release" after an operation. Before relying on restored data, verify the admission record has not been changed by the resumed work; acceptance tooling must never modify admission. If a restore was denied and the owner decides to authorize `restore`, that is a separate explicit admission change requiring verification of the existing state first.

## 13. Stop conditions for recovery

When recovery requires any of the following, stop and obtain Owner authorization instead of improvising: disabling or weakening admission or preflight checks, touching firewall rules outside `egress-guard apply/check`, pruning Docker or deleting backups/evidence, changing credentials or admission records, or restarting the host.
