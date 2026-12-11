#!/usr/bin/env python3
"""ChronosGraph restore acceptance (Local Pilot D-5 content-check reuse).

Complements `eternalctl chronos-graph restore-check` (which only proves
readiness on the isolated copy) by verifying the restored *memory content*
and memory id, using the fixed admitted image on the rootful Docker daemon.

Runbooks: docs/operations/chronos-graph.md and
docs/operations/chronos-graph-recovery.md.

Safety rules implemented here:

- stdlib-only; the only host actions are read-only checks plus exactly one
  short-lived container, created, inspected and removed by this script;
- the backup identity is verified before anything else (file name, full-file
  SHA-256 against the manifest, schema list) and the restored database must
  be byte-identical to the backup (same SHA-256);
- isolation is enforced against the paths given on the command line: the
  restore directory must exist, contain the restored database, and share no
  path with the live data directory or the backup directory;
- the container uses the fixed image ID passed as ``sha256:...``, runs with
  no network, never pulls, read-only root, tmpfs /tmp, dropped capabilities,
  no-new-privileges, CPU/memory/PID limits, only the restore directory
  mounted writable and the credential directory read-only, no published
  ports (the tool does not accept a port flag);
- the live container is never stopped, restarted or replaced; cleanup
  removes only the container this script created, by its recorded name;
- backups, restored databases and evidence are never deleted or overwritten;
  evidence output must not already exist;
- the Bearer token is read from a protected file or stdin and passed to the
  container only via stdin; it never appears in argv, logs or evidence;
- admission records are read nowhere and modified nowhere.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

DB_NAME = "memories.db"
IMAGE_PREFIX = "sha256:"
CONTAINER_NAME_PREFIX = "eternal-restore-accepted-"
DEFAULT_DOCKER_HOST_PREFIX = "unix:///"
DEFAULT_MEMORY_LIMIT = "6g"
DEFAULT_CPUS = "4"
DEFAULT_PIDS_LIMIT = "512"
DEFAULT_READY_TIMEOUT = 300.0
CLIENT_SCRIPT_NAME = "chronosgraph_mcp.py"
INNER_URL = "http://127.0.0.1:8765/mcp"
RESTORED_UID = 10001
RESTORED_GID = 10001
RESTORED_MODE = 0o600
MEMORY_LIMIT_PATTERN = r"\d+([bkmg])?"
CPUS_PATTERN = r"\d+(\.\d+)?"
PIDS_PATTERN = r"\d+"


class RestoreError(Exception):
    """Verification or configuration error; exit code 2."""


def _check_path_arg(name: str, value: Path | None) -> None:
    """CLI paths must be absolute, without '..' components (operator-supplied)."""
    if value is None:
        return
    if not value.is_absolute() or ".." in value.parts:
        raise RestoreError(f"{name} must be an absolute path without '..' components")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_inside(path: Path, directory: Path) -> bool:
    return str(path.resolve()).startswith(str(directory.resolve()).rstrip("/") + "/")


def _same_or_inside(a: Path, b: Path) -> bool:
    return a.resolve() == b.resolve() or _is_inside(a, b) or _is_inside(b, a)


class DockerRunner:
    """Thin recorded wrapper around docker CLI; only explicit subcommands."""

    def __init__(self, docker_host: str, timeout: float = 120.0) -> None:
        self.docker_host = docker_host
        self.timeout = timeout
        self.calls: list[list[str]] = []

    def env(self) -> dict:
        env = dict(os.environ)
        env["DOCKER_HOST"] = self.docker_host
        return env

    def run(self, args: list[str], *, check: bool = True, capture: bool = True, input_bytes: bytes | None = None, timeout: float | None = None) -> subprocess.CompletedProcess:
        argv = ["docker", *args]
        self.calls.append(list(argv))
        result = subprocess.run(
            argv,
            env=self.env(),
            check=False,
            capture_output=capture,
            input=input_bytes,
            timeout=timeout or self.timeout,
        )
        if check and result.returncode != 0:
            raise RestoreError(f"docker command failed: {' '.join(args[:3])} (code {result.returncode})")
        return result

    def runs(self) -> int:
        """Count `docker run` invocations recorded so far."""
        return sum(1 for argv in self.calls if len(argv) > 1 and argv[1] == "run")


def load_d4_evidence(path: Path) -> tuple[str, str, str]:
    try:
        evidence = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RestoreError(f"D-4 evidence unreadable or invalid JSON: {type(exc).__name__}") from None
    if not isinstance(evidence, dict):
        raise RestoreError("D-4 evidence is not a JSON object")
    marker = evidence.get("marker")
    memory_id = evidence.get("memory_id")
    project = evidence.get("project")
    if not isinstance(marker, str) or not marker.strip():
        raise RestoreError("D-4 evidence has no usable 'marker'")
    if not isinstance(memory_id, str) or not memory_id.strip():
        raise RestoreError("D-4 evidence has no usable 'memory_id'")
    if not isinstance(project, str) or not project.strip():
        raise RestoreError("D-4 evidence has no usable 'project'")
    return marker, memory_id, project


def verify_backup_identity(backup: Path, manifest_path: Path, restore_dir: Path) -> dict:
    if not backup.is_file():
        raise RestoreError(f"backup file not found: {backup}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RestoreError(f"backup manifest unreadable or invalid JSON: {type(exc).__name__}") from None
    if not isinstance(manifest, dict) or manifest.get("file") != backup.name:
        raise RestoreError("backup manifest does not describe this backup file")
    backup_digest = sha256_file(backup)
    if backup_digest != manifest.get("sha256"):
        raise RestoreError("backup checksum mismatch against the manifest")
    restored = restore_dir / DB_NAME
    if not restored.is_file():
        raise RestoreError(f"restore directory has no {DB_NAME}; run 'eternalctl chronos-graph restore' first")
    restored_digest = sha256_file(restored)
    if restored_digest != backup_digest:
        raise RestoreError("restored database is not byte-identical to the backup (unexpected)")
    stat = restored.stat()
    identity = {
        "backup": backup.name,
        "sha256": backup_digest,
        "bytes": backup.stat().st_size,
        "manifest_bytes": manifest.get("bytes"),
        "manifest_schemaVersions": manifest.get("schemaVersions"),
        "manifest_sourceImageId": manifest.get("sourceImageId"),
        "restored_sha256": restored_digest,
        "restored_mode": oct(stat.st_mode & 0o777),
        "restored_uid": stat.st_uid,
        "restored_gid": stat.st_gid,
    }
    if identity["manifest_bytes"] is not None and identity["bytes"] != identity["manifest_bytes"]:
        raise RestoreError("backup size does not match the manifest")
    if manifest.get("schemaVersions") is None or not isinstance(manifest.get("schemaVersions"), list):
        raise RestoreError("backup manifest does not record schema versions")
    if stat.st_mode & 0o777 != RESTORED_MODE or stat.st_uid != RESTORED_UID or stat.st_gid != RESTORED_GID:
        raise RestoreError(f"restored database is not {RESTORED_UID}:{RESTORED_GID} mode {oct(RESTORED_MODE)}; re-prepare the restore directory")
    return identity


def verify_isolation(restore_dir: Path, live_data_dir: Path, backup_dir: Path | None) -> None:
    db = restore_dir / DB_NAME
    if _same_or_inside(restore_dir, live_data_dir):
        raise RestoreError("restore directory overlaps the live data directory")
    if _same_or_inside(db.resolve().parent, live_data_dir):
        raise RestoreError("restore directory overlaps the live data directory")
    if backup_dir is not None and _same_or_inside(restore_dir, backup_dir):
        raise RestoreError("restore directory overlaps the backup directory")


def run_container(runner: DockerRunner, *, container_name: str, image_id: str, restore_dir: Path, credentials_dir: Path, memory_limit: str, cpus: str, pids_limit: str) -> None:
    digest = image_id.removeprefix(IMAGE_PREFIX)
    if digest == image_id or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise RestoreError("image must be given as sha256:<full sha256 image id>")
    args = [
        "run",
        "-d",
        "--name",
        container_name,
        "--pull",
        "never",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/work",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        memory_limit,
        "--cpus",
        cpus,
        "--pids-limit",
        pids_limit,
        "-v",
        f"{restore_dir.resolve()}:/data",
        "-v",
        f"{credentials_dir.resolve()}:/run/chronos/credentials:ro",
        image_id,
    ]
    runner.run(args, capture=False)


def wait_healthy(runner: DockerRunner, container_name: str, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = runner.run(
            ["inspect", "--format", "{{.State.Health.Status}}", container_name],
            check=False,
        )
        status = result.stdout.decode("utf-8", errors="replace").strip()
        if status == "healthy":
            return "healthy"
        if result.returncode != 0:
            time.sleep(2.0)
            continue
        time.sleep(2.0)
    raise RestoreError(f"container did not become healthy within {timeout} s")


def run_content_probe(
    runner: DockerRunner,
    *,
    container_name: str,
    marker: str,
    project: str,
    top_k: int,
    token: str,
    timeout: float,
) -> dict:
    module_dir = Path(__file__).resolve().parent
    client_script = module_dir / CLIENT_SCRIPT_NAME
    venv_check = runner.run(["exec", container_name, "test", "-x", "/app/.venv/bin/python"], check=False)
    if venv_check.returncode != 0:
        raise RestoreError("container does not expose the expected Python virtualenv")
    if not client_script.is_file():
        raise RestoreError("MCP client module not found next to this script")
    probe = json.dumps({"query": marker, "project": project, "top_k": top_k})
    # The client script is copied into the container's private /work tmpfs; the
    # token and the probe payload are piped over stdin, never via host files.
    runner.run(["cp", str(client_script), f"{container_name}:/work/{CLIENT_SCRIPT_NAME}"])
    result = runner.run(
        [
            "exec",
            "-i",
            container_name,
            "/app/.venv/bin/python",
            f"/work/{CLIENT_SCRIPT_NAME}",
            "--url",
            INNER_URL,
            "--probe-stdin",
            "--timeout",
            str(int(timeout)),
        ],
        input_bytes=f"{token.rstrip()}\n{probe}\n".encode("utf-8"),
    )
    try:
        return json.loads(result.stdout.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        raise RestoreError("in-container probe produced no valid JSON") from None


def evaluate_probe(probe: dict, memory_id: str) -> tuple[bool, str]:
    search = probe.get("search") if isinstance(probe, dict) else None
    if not isinstance(search, dict) or "results" not in search:
        error = (search or {}).get("error") if isinstance(search, dict) else "no search result"
        return False, f"search failed: {error}"
    results = search["results"]
    if not isinstance(results, list):
        return False, "malformed search result"
    exact = [item for item in results if isinstance(item, dict) and item.get("exact") is True]
    matches_ids = {item["id"] for item in exact if isinstance(item.get("id"), str)}
    if len(exact) != 1:
        return False, f"exact_matches={len(exact)}"
    if matches_ids != {memory_id}:
        return False, f"memory_id_match={matches_ids == {memory_id}}"
    return True, f"exact_matches=1 ids=1"


def run_restore_acceptance(
    backup: Path,
    manifest: Path,
    restore_dir: Path,
    live_data_dir: Path,
    backup_dir: Path | None,
    credentials_dir: Path,
    image_id: str,
    token: str,
    d4_evidence: Path,
    evidence_file: Path,
    docker_host: str,
    ready_timeout: float,
    exec_timeout: float,
    top_k: int,
    memory_limit: str = DEFAULT_MEMORY_LIMIT,
    cpus: str = DEFAULT_CPUS,
    pids_limit: str = DEFAULT_PIDS_LIMIT,
    runner: DockerRunner | None = None,
) -> tuple[int, dict]:
    evidence: dict = {
        "script": "chronosgraph_restore.py",
        "started_at": _now(),
        "docker_host": docker_host,
        "results": [],
    }

    if evidence_file.exists():
        raise RestoreError(f"evidence file {evidence_file} already exists; choose a new path (recovery runbook section 11)")
    marker, memory_id, project = load_d4_evidence(d4_evidence)
    evidence["d4_evidence"] = {"marker_preview": marker[:12] + "...", "memory_id": memory_id, "project": project}
    verify_isolation(restore_dir, live_data_dir, backup_dir)
    identity = verify_backup_identity(backup, manifest, restore_dir)
    evidence["backup_identity"] = identity
    if runner is None:
        runner = DockerRunner(docker_host)

    container_name = CONTAINER_NAME_PREFIX + secrets.token_hex(4)
    evidence["container"] = {"name": container_name, "image": image_id, "pull": "never", "network": "none"}
    try:
        run_container(
            runner,
            container_name=container_name,
            image_id=image_id,
            restore_dir=restore_dir,
            credentials_dir=credentials_dir,
            memory_limit=memory_limit,
            cpus=cpus,
            pids_limit=pids_limit,
        )
        health = wait_healthy(runner, container_name, ready_timeout)
        evidence["container"]["health"] = health
        probe = run_content_probe(
            runner,
            container_name=container_name,
            marker=marker,
            project=project,
            top_k=top_k,
            token=token,
            timeout=exec_timeout,
        )
        ok, detail = evaluate_probe(probe, memory_id)
        evidence["probe"] = probe
        evidence["results"].append(
            {"id": "R01", "name": "isolated restore content verified", "status": "PASS" if ok else "FAIL", "detail": detail}
        )
        evidence["ok"] = ok
    finally:
        result = runner.run(["rm", "-f", container_name], check=False)
        evidence["container"]["removed"] = result.returncode == 0
    evidence["finished_at"] = _now()
    evidence_file.parent.mkdir(parents=True, exist_ok=True)
    evidence_file.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    failures = [item for item in evidence["results"] if item["status"] == "FAIL"]
    return (0 if not failures else 1), evidence


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ChronosGraph restore content acceptance (isolated copy, fixed image; live service untouched).")
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True, help="backup manifest (.json) next to the backup")
    parser.add_argument("--restore-dir", type=Path, required=True, help="directory prepared by 'eternalctl chronos-graph restore'")
    parser.add_argument("--live-data-dir", type=Path, required=True, help="current CHRONOS_DATA_DIR (used only for isolation checks)")
    parser.add_argument("--backup-dir", type=Path, default=None, help="current CHRONOS_BACKUP_DIR (used only for isolation checks)")
    parser.add_argument("--credentials-dir", type=Path, required=True, help="credential registry directory (mounted read-only)")
    parser.add_argument("--image", required=True, help="admitted image ID, sha256:<full id>")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--token-file", type=Path, help="path to the token file (0600, owner-managed)")
    group.add_argument("--token-stdin", action="store_true", help="read the token from stdin, one line")
    parser.add_argument("--d4-evidence", type=Path, required=True, help="D-4 evidence JSON holding the marker and memory id")
    parser.add_argument("--evidence-file", type=Path, required=True, help="machine-readable result (must not exist)")
    parser.add_argument("--docker-host", default=DEFAULT_DOCKER_HOST_PREFIX + "var/run/docker.sock", help="rootful daemon socket (unix:// only)")
    parser.add_argument("--ready-timeout", type=float, default=DEFAULT_READY_TIMEOUT)
    parser.add_argument("--exec-timeout", type=float, default=30.0)
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument("--memory-limit", default=DEFAULT_MEMORY_LIMIT)
    parser.add_argument("--cpus", default=DEFAULT_CPUS)
    parser.add_argument("--pids-limit", default=DEFAULT_PIDS_LIMIT)
    args = parser.parse_args(argv)

    try:
        token = args.token_file.read_text(encoding="utf-8").strip() if args.token_file else sys.stdin.readline().rstrip("\n")
        if not token:
            raise RestoreError("no token provided")
        if not args.docker_host.startswith(DEFAULT_DOCKER_HOST_PREFIX) or len(args.docker_host) <= len(DEFAULT_DOCKER_HOST_PREFIX):
            raise RestoreError("--docker-host must be a unix:// socket path")
        for name, value, pattern in (
            ("--memory-limit", args.memory_limit, MEMORY_LIMIT_PATTERN),
            ("--cpus", args.cpus, CPUS_PATTERN),
            ("--pids-limit", args.pids_limit, PIDS_PATTERN),
        ):
            if re.fullmatch(pattern, value) is None:
                raise RestoreError(f"{name} does not match {pattern!r}")
        for name, value in (
            ("--backup", args.backup),
            ("--manifest", args.manifest),
            ("--restore-dir", args.restore_dir),
            ("--live-data-dir", args.live_data_dir),
            ("--credentials-dir", args.credentials_dir),
            ("--d4-evidence", args.d4_evidence),
            ("--evidence-file", args.evidence_file),
            ("--token-file", args.token_file),
        ):
            _check_path_arg(name, value)
        code, _ = run_restore_acceptance(
            backup=args.backup,
            manifest=args.manifest,
            restore_dir=args.restore_dir,
            live_data_dir=args.live_data_dir,
            backup_dir=args.backup_dir,
            credentials_dir=args.credentials_dir,
            image_id=args.image,
            token=token,
            d4_evidence=args.d4_evidence,
            evidence_file=args.evidence_file,
            docker_host=args.docker_host,
            ready_timeout=args.ready_timeout,
            exec_timeout=args.exec_timeout,
            top_k=args.top_k,
            memory_limit=args.memory_limit,
            cpus=args.cpus,
            pids_limit=args.pids_limit,
        )
        return code
    except RestoreError as exc:
        print(f"REFUSED {exc}", file=sys.stderr)
        return 2
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"REFUSED {exc.__class__.__name__}: a docker or file operation failed unexpectedly", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
