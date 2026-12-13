#!/usr/bin/env python3
"""ChronosGraph restore content acceptance (Local Pilot D-5 content-check reuse).

Complements `eternalctl chronos-graph restore-check` (which only proves
readiness on the isolated copy) by verifying the restored *memory content*
and memory id, using the fixed admitted image on the rootful Docker daemon.

Runbooks: docs/operations/chronos-graph.md and
docs/operations/chronos-graph-recovery.md.

Safety rules implemented here:

- stdlib-only; the only host actions are read-only checks plus exactly one
  short-lived container, created, inspected and removed by this script;
- the same trusted host-local configuration and eternalctl service lock are
  used for the whole run; admission and backup verification are delegated to
  eternalctl, while the existing internal restore preflight validates the
  recorded artifact, schema, owner/mode and Credential Registry without
  re-entering a lock-taking command; admission records are never modified;
- the backup identity is verified before anything else (file name, full-file
  SHA-256 against the manifest, schema list) and the restored database must
  be byte-identical to the backup (same SHA-256);
- isolation is fail-closed against the trusted service configuration: paths
  given on the command line must match configured live data, backup and
  credential directories; the
  restore directory must be a real directory (no symlinks) separated from
  the live data and backup directories, the database must be a regular file
  with exactly one link, UID/GID/mode as restored, and no hard link or
  shared inode with the live or backup database; no other *running*
  container may mount the restore directory or an overlapping ancestor or
  descendant (no second writer);
- the service-wide `<CHRONOS_STATE_DIR>/.eternalctl.lock` guards the run;
- only `/usr/bin/docker` and `unix:///var/run/docker.sock` are accepted;
  Docker context/config environment is discarded, and DockerRootDir and
  security options must identify the expected rootful daemon;
- the container uses the fixed image ID passed as ``sha256:...`` and the
  proven D-5 runtime configuration: `--user 10001:10001`, no network, never
  pulled, read-only root, tmpfs `/tmp:rw,nosuid,nodev,size=1g`, dropped
  capabilities, `no-new-privileges:true`, memory/swap/CPU/PID limits,
  `--stop-timeout 60`, `-e REMOTE_ALLOWED_HOSTS='127.0.0.1:*'` and `--mount`
  bind forms without implicit host directory creation (only the restore
  directory mounted writable and the credential directory read-only, no
  published ports, no docker-argument passthrough);
- container ownership: the full container ID is captured from create time
  and confirmed by Inspect (Id, Name, image) before the probe; the graceful
  stop and the removal reference the captured ID only; a failed create is
  never cleaned up by name alone and no container is removed without
  captured ownership evidence; the live container is never stopped,
  restarted or replaced; a cleanup failure is always FAIL and preserves
  the backup, the restored database and the evidence;
- the MCP client script is mounted read-only over the existing venv
  activation file, and the token and probe payload are piped over stdin
  (`--token-stdin --probe-stdin`); the token never appears in argv, logs or
  evidence;
- backups, restored databases and evidence are never deleted or overwritten;
  evidence output must not already exist; evidence files are written 0600,
  atomically with fsync.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import secrets
import stat as stat_module
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import datetime, UTC
from pathlib import Path

DB_NAME = "memories.db"
IMAGE_PREFIX = "sha256:"
CONTAINER_NAME_PREFIX = "eternal-restore-accepted-"
DEFAULT_DOCKER_HOST_PREFIX = "unix:///"
TRUSTED_SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TRUSTED_DOCKER_BINARY = "/usr/bin/docker"
TRUSTED_PYTHON = "/usr/bin/python3"
ROOTFUL_DOCKER_HOST = "unix:///var/run/docker.sock"
ROOTFUL_DOCKER_ROOT = "/var/lib/docker"
DEFAULT_ETERNAL_CONFIG = Path("/etc/eternal/chronos-graph.env")
DEFAULT_MEMORY_LIMIT = "6g"
DEFAULT_CPUS = "4"
DEFAULT_PIDS_LIMIT = "512"
DEFAULT_READY_TIMEOUT = 300.0
DEFAULT_HTTP_TIMEOUT = 45.0  # matches the upstream request budget plus observed latency
DEFAULT_EXEC_TIMEOUT = 90.0  # must exceed the full in-container HTTP sequence
DEFAULT_STOP_TIMEOUT = 60
CLIENT_SCRIPT_NAME = "chronosgraph_mcp.py"
CLIENT_SCRIPT_TARGET = "/app/.venv/bin/activate"
INNER_URL = "http://127.0.0.1:8765/mcp"
RESTORED_UID = 10001
RESTORED_GID = 10001
RESTORED_MODE = 0o600
MEMORY_LIMIT_PATTERN = r"\d+([bkmg])?"
CPUS_PATTERN = r"\d+(\.\d+)?"
PIDS_PATTERN = r"\d+"
HEX64 = frozenset("0123456789abcdef")
DOCKER_SUBCOMMANDS = frozenset({"exec", "info", "inspect", "ps", "rm", "run", "stop"})
DOCKER_ARG_PATTERN = re.compile(r"^[A-Za-z0-9_./:@,={}*|+ -]+$")


class RestoreError(Exception):
    """Verification or configuration error; exit code 2."""


def _check_path_arg(name: str, value: Path | None) -> Path | None:
    """Return a canonical CLI path only when it stays inside the working directory."""
    if value is None:
        return None
    if not value.is_absolute() or ".." in value.parts:
        raise RestoreError(f"{name} must be an absolute path without '..' components")
    if value.is_symlink():
        raise RestoreError(f"{name} must not be a symlink")
    try:
        root = os.path.realpath(os.getcwd())
        resolved = os.path.realpath(value)
    except (OSError, RuntimeError) as exc:
        raise RestoreError(f"{name} cannot be resolved: {type(exc).__name__}") from None
    root_prefix = root if root.endswith(os.sep) else root + os.sep
    if resolved != root and not resolved.startswith(root_prefix):
        raise RestoreError(f"{name} must resolve inside the working directory")
    return Path(resolved)


def _validate_timeout(name: str, timeout: float) -> float:
    if not math.isfinite(timeout) or timeout <= 0:
        raise RestoreError(f"{name} must be a finite positive number of seconds")
    return float(timeout)


def _now() -> str:
    return datetime.now(UTC).isoformat()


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
        if docker_host != ROOTFUL_DOCKER_HOST:
            raise RestoreError(f"docker host must be fixed to {ROOTFUL_DOCKER_HOST}")
        self.docker_host = docker_host
        self.timeout = timeout
        self.calls: list[list[str]] = []

    def env(self) -> dict:
        return {
            "PATH": TRUSTED_SYSTEM_PATH,
            "HOME": "/root",
            "DOCKER_HOST": ROOTFUL_DOCKER_HOST,
        }

    def run(
        self,
        args: list[str],
        *,
        check: bool = True,
        capture: bool = True,
        input_bytes: bytes | None = None,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess:
        safe_args: list[str] = []
        for arg in args:
            match = DOCKER_ARG_PATTERN.fullmatch(arg) if isinstance(arg, str) else None
            if match is None:
                raise RestoreError("unsafe docker argument")
            safe_args.append(match.group(0))
        if not safe_args or safe_args[0] not in DOCKER_SUBCOMMANDS:
            raise RestoreError("unsafe docker argument")
        argv = [TRUSTED_DOCKER_BINARY, *safe_args]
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
            raise RestoreError(f"docker command failed: {' '.join(safe_args[:3])} (code {result.returncode})")
        return result

    def runs(self) -> int:
        """Count `docker run` invocations recorded so far."""
        return sum(1 for argv in self.calls if len(argv) > 1 and argv[1] == "run")


def eternalctl_argv() -> list[str]:
    """Locate the repository's operator CLI; fail closed when absent."""
    eternalctl = Path(__file__).resolve().parents[2] / "bin" / "eternalctl"
    if not eternalctl.is_file():
        raise RestoreError("bin/eternalctl not found; trusted admission and verify-backup cannot be delegated")
    return [TRUSTED_PYTHON, "-I", str(eternalctl)]


def run_eternalctl(args: list[str], *, timeout: float = 300.0) -> None:
    """Run an existing eternalctl subcommand and require success (exit 0)."""
    argv = [*eternalctl_argv(), *args]
    try:
        result = subprocess.run(
            argv,
            env={
                "PATH": TRUSTED_SYSTEM_PATH,
                "HOME": "/root",
                "DOCKER_HOST": ROOTFUL_DOCKER_HOST,
            },
            check=False,
            capture_output=True,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RestoreError(f"eternalctl {' '.join(args[:2])} could not be run: {type(exc).__name__}") from None
    if result.returncode != 0:
        raise RestoreError(f"eternalctl {' '.join(args[:2])} denied or failed (exit {result.returncode})")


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


def verify_backup_identity(
    backup: Path,
    manifest_path: Path,
    restore_dir: Path,
    live_data_dir: Path,
    backup_dir: Path | None,
) -> dict:
    if not backup.is_file() or backup.is_symlink():
        raise RestoreError(f"backup file not found (or not a regular file): {backup}")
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
    if not restored.is_file() or restored.is_symlink():
        raise RestoreError(
            f"restore directory has no regular {DB_NAME} (or it is a symlink); run 'eternalctl chronos-graph restore' first"
        )
    restored_digest = sha256_file(restored)
    if restored_digest != backup_digest:
        raise RestoreError("restored database is not byte-identical to the backup (unexpected)")
    info = restored.lstat()
    if not stat_module.S_ISREG(info.st_mode):
        raise RestoreError("restored database is not a regular file")
    if info.st_nlink != 1:
        raise RestoreError("restored database has more than one hard link")
    for other in (live_data_dir / DB_NAME, backup):
        try:
            other_info = other.stat()
        except FileNotFoundError:
            continue
        except OSError:
            raise RestoreError("could not verify inode separation from live data and backup (fail-closed)") from None
        if other_info.st_ino == info.st_ino and other_info.st_dev == info.st_dev:
            raise RestoreError(f"restored database shares an inode with {other}")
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
        "restored_nlink": info.st_nlink,
    }
    if identity["manifest_bytes"] is not None and identity["bytes"] != identity["manifest_bytes"]:
        raise RestoreError("backup size does not match the manifest")
    if manifest.get("schemaVersions") is None or not isinstance(manifest.get("schemaVersions"), list):
        raise RestoreError("backup manifest does not record schema versions")
    if stat.st_mode & 0o777 != RESTORED_MODE or stat.st_uid != RESTORED_UID or stat.st_gid != RESTORED_GID:
        expected = f"{RESTORED_UID}:{RESTORED_GID} mode {oct(RESTORED_MODE)}"
        raise RestoreError(f"restored database is not {expected}; re-prepare the restore directory")
    return identity


def verify_isolation(restore_dir: Path, live_data_dir: Path, backup_dir: Path | None) -> None:
    if restore_dir.is_symlink() or not restore_dir.is_dir():
        raise RestoreError("restore directory must be a real directory (no symlinks)")
    db = restore_dir / DB_NAME
    try:
        db_info = db.lstat()
    except OSError:
        db_info = None
    if db_info is not None and (not stat_module.S_ISREG(db_info.st_mode) or db.is_symlink()):
        raise RestoreError(f"{DB_NAME} must be a regular file (no symlinks or special files)")
    if _same_or_inside(restore_dir, live_data_dir):
        raise RestoreError("restore directory overlaps the live data directory")
    if _same_or_inside(db.resolve().parent, live_data_dir):
        raise RestoreError("restore directory overlaps the live data directory")
    if backup_dir is not None and _same_or_inside(restore_dir, backup_dir):
        raise RestoreError("restore directory overlaps the backup directory")
    if restore_dir.stat().st_mode & 0o777 != 0o700:
        raise RestoreError("restore directory must have mode 0700 as prepared by 'eternalctl chronos-graph restore'")


def verify_daemon_identity(runner: DockerRunner) -> dict:
    """Read and verify the daemon identity; refuse anything but a rootful daemon."""
    result = runner.run(
        ["info", "--format", "{{.DockerRootDir}}|{{.OperatingSystem}}|{{.SecurityOptions}}"],
        check=False,
    )
    if result.returncode != 0:
        raise RestoreError("docker daemon identity could not be read (fail-closed)")
    text = result.stdout.decode("utf-8", errors="replace").strip()
    parts = text.split("|")
    docker_root = parts[0]
    operating_system = parts[1] if len(parts) > 1 else ""
    security_options = parts[2] if len(parts) > 2 else ""
    if docker_root != ROOTFUL_DOCKER_ROOT or not operating_system or not security_options.strip() or len(parts) != 3:
        raise RestoreError("docker daemon identity incomplete (fail-closed)")
    if "rootless" in security_options.lower():
        raise RestoreError("the selected daemon reports rootless; restore acceptance requires the rootful daemon")
    return {
        "docker_root": docker_root,
        "operating_system": operating_system,
        "security_options": security_options.strip(),
    }


def assert_no_active_container(runner: DockerRunner, restore_dir: Path) -> None:
    """Refuse when any running container already mounts the restore directory (no second writer)."""
    listing = runner.run(["ps", "--format", "{{.ID}}"], check=False)
    if listing.returncode != 0:
        raise RestoreError("running containers could not be listed (fail-closed)")
    for container in listing.stdout.decode("utf-8", errors="replace").split():
        mounts = runner.run(["inspect", "--format", "{{json .Mounts}}", container], check=False)
        if mounts.returncode != 0:
            raise RestoreError(f"mounts of running container {container[:12]} could not be inspected (fail-closed)")
        try:
            parsed = json.loads(mounts.stdout.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            raise RestoreError(f"mounts of running container {container[:12]} were unreadable (fail-closed)") from None
        if not isinstance(parsed, list):
            raise RestoreError(f"mounts of running container {container[:12]} are not a list (fail-closed)")
        for mount in parsed:
            if not isinstance(mount, dict):
                continue
            source_value = mount.get("Source")
            if not isinstance(source_value, str) or not source_value:
                continue
            source = Path(source_value)
            if _same_or_inside(restore_dir, source):
                raise RestoreError(
                    f"running container {container[:12]} already mounts the restore directory; refusing to start a second writer"
                )


def run_container(
    runner: DockerRunner,
    *,
    container_name: str,
    image_id: str,
    restore_dir: Path,
    credentials_dir: Path,
    client_script: Path,
    memory_limit: str,
    cpus: str,
    pids_limit: str,
) -> str:
    """Create the isolated container and return its full ID (ownership evidence)."""
    digest = image_id.removeprefix(IMAGE_PREFIX)
    if digest == image_id or len(digest) != 64 or any(ch not in HEX64 for ch in digest):
        raise RestoreError("image must be given as sha256:<full sha256 image id>")
    if not client_script.is_file():
        raise RestoreError("MCP client module not found next to this script")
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
        "/tmp:rw,nosuid,nodev,size=1g",
        "--user",
        f"{RESTORED_UID}:{RESTORED_GID}",
        "--memory",
        memory_limit,
        "--memory-swap",
        memory_limit,
        "--cpus",
        cpus,
        "--pids-limit",
        pids_limit,
        "--stop-timeout",
        str(DEFAULT_STOP_TIMEOUT),
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "-e",
        "REMOTE_ALLOWED_HOSTS=127.0.0.1:*",
        "--mount",
        f"type=bind,source={restore_dir.resolve()},target=/data",
        "--mount",
        f"type=bind,source={credentials_dir.resolve()},target=/run/chronos/credentials,readonly",
        "--mount",
        f"type=bind,source={client_script.resolve()},target={CLIENT_SCRIPT_TARGET},readonly",
        image_id,
    ]
    result = runner.run(args, capture=True)
    container_id = result.stdout.decode("utf-8", errors="replace").strip()
    if len(container_id) != 64 or any(ch not in HEX64 for ch in container_id):
        raise RestoreError(
            "docker run did not return a full container ID; refusing to operate without ownership evidence"
        )
    return container_id


def verify_ownership(runner: DockerRunner, *, container_id: str, container_name: str, image_id: str) -> dict:
    """Confirm by Inspect that the captured ID is the container this script created."""
    result = runner.run(
        [
            "inspect",
            "--format",
            r"{{.Id}}|{{.Name}}|{{.Config.Image}}|{{.Image}}|{{.Created}}",
            container_id,
        ],
        check=False,
    )
    if result.returncode != 0:
        raise RestoreError("ownership inspect failed for the created container (fail-closed)")
    text = result.stdout.decode("utf-8", errors="replace").strip()
    parts = text.split("|")
    if len(parts) != 5:
        raise RestoreError("ownership inspect output was unreadable (fail-closed)")
    inspected_id, inspected_name, config_image, image, created = parts
    if inspected_id != container_id or inspected_name != f"/{container_name}":
        raise RestoreError("ownership inspect mismatch; refusing to use or remove the container")
    if config_image != image_id and image != image_id:
        raise RestoreError("created container does not run the requested image ID (fail-closed)")
    return {
        "container_id": container_id,
        "name": inspected_name,
        "config_image": config_image,
        "image": image,
        "created": created,
    }


def wait_healthy(runner: DockerRunner, container_id: str, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = runner.run(
            ["inspect", "--format", "{{.State.Health.Status}}", container_id],
            check=False,
        )
        status = result.stdout.decode("utf-8", errors="replace").strip()
        if status == "healthy":
            return "healthy"
        time.sleep(2.0)
    raise RestoreError(f"container did not become healthy within {timeout} s")


def run_content_probe(
    runner: DockerRunner,
    *,
    container_id: str,
    marker: str,
    project: str,
    top_k: int,
    token: str,
    http_timeout: float,
    exec_timeout: float,
) -> dict:
    """Run the MCP client inside the container; the token travels only over stdin."""
    venv_check = runner.run(["exec", container_id, "test", "-x", "/app/.venv/bin/python"], check=False)
    if venv_check.returncode != 0:
        raise RestoreError("container does not expose the expected Python virtualenv")
    probe = json.dumps({"query": marker, "project": project, "top_k": top_k})
    try:
        result = runner.run(
            [
                "exec",
                "-i",
                container_id,
                "/app/.venv/bin/python",
                CLIENT_SCRIPT_TARGET,
                "--url",
                INNER_URL,
                "--token-stdin",
                "--probe-stdin",
                "--timeout",
                str(http_timeout),
            ],
            input_bytes=f"{token.rstrip()}\n{probe}\n".encode(),
            timeout=exec_timeout,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise RestoreError(f"in-container probe did not complete: {type(exc).__name__}") from None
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
    matches_ids = {item["memory_id"] for item in exact if isinstance(item.get("memory_id"), str) and item["memory_id"]}
    if len(exact) != 1:
        return False, f"exact_matches={len(exact)}"
    if matches_ids != {memory_id}:
        return False, f"memory_id_match={matches_ids == {memory_id}}"
    return True, "exact_matches=1 ids=1"


def attempt_cleanup(runner: DockerRunner, container_id: str) -> dict:
    """Gracefully stop and remove the captured container; never `rm -f` by name."""
    cleanup: dict = {"container_id": container_id, "stopped": False, "removed": False, "failed": None}
    try:
        stop = runner.run(
            ["stop", "--timeout", str(DEFAULT_STOP_TIMEOUT), container_id],
            check=False,
            timeout=DEFAULT_STOP_TIMEOUT + 15,
        )
        cleanup["stopped"] = stop.returncode == 0
    except (subprocess.SubprocessError, OSError) as exc:
        cleanup["failed"] = f"stop: {type(exc).__name__}"
    try:
        remove = runner.run(["rm", container_id], check=False)
        cleanup["removed"] = remove.returncode == 0
    except (subprocess.SubprocessError, OSError) as exc:
        cleanup["failed"] = f"rm: {type(exc).__name__}"
    if not (cleanup["stopped"] and cleanup["removed"]) and cleanup["failed"] is None:
        cleanup["failed"] = "stop or rm exited unsuccessfully"
    return cleanup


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
    http_timeout: float,
    exec_timeout: float,
    top_k: int,
    memory_limit: str = DEFAULT_MEMORY_LIMIT,
    cpus: str = DEFAULT_CPUS,
    pids_limit: str = DEFAULT_PIDS_LIMIT,
    runner: DockerRunner | None = None,
    external_checks: dict[str, Callable[[], None]] | None = None,
    config_path: Path | None = None,
    deployment=None,
) -> tuple[int, dict]:
    """Run the isolated restore content check.

    ``external_checks`` and ``deployment`` allow fixture tests to substitute
    trusted CLI checks and the configured deployment. Production resolves the
    same host-local configuration as eternalctl.
    """
    external_checks = external_checks or {}
    evidence: dict = {
        "script": "chronosgraph_restore.py",
        "started_at": _now(),
        "docker_host": docker_host,
        "results": [],
    }

    ready_timeout = _validate_timeout("--ready-timeout", ready_timeout)
    http_timeout = _validate_timeout("--http-timeout", http_timeout)
    exec_timeout = _validate_timeout("--exec-timeout", exec_timeout)
    if exec_timeout <= http_timeout:
        raise RestoreError("--exec-timeout must exceed --http-timeout (the in-container HTTP sequence is longer than one request)")
    digest = image_id.removeprefix(IMAGE_PREFIX)
    if digest == image_id or len(digest) != 64 or any(ch not in HEX64 for ch in digest):
        raise RestoreError("image must be given as sha256:<full sha256 image id>")
    if evidence_file.exists():
        raise RestoreError(f"evidence file {evidence_file} already exists; choose a new path (recovery runbook section 11)")
    marker, memory_id, project = load_d4_evidence(d4_evidence)
    evidence["d4_evidence"] = {"marker_preview": marker[:12] + "...", "memory_id": memory_id, "project": project}
    if runner is None:
        runner = DockerRunner(docker_host)

    if deployment is None:
        config_path = config_path or DEFAULT_ETERNAL_CONFIG
        lib_dir = Path(__file__).resolve().parents[2] / "lib"
        if str(lib_dir) not in sys.path:
            sys.path.insert(0, str(lib_dir))
        try:
            from eternal.chronos import ChronosDeployment

            deployment = ChronosDeployment(config_path)
        except Exception as exc:
            raise RestoreError(f"trusted ChronosGraph configuration could not be loaded: {type(exc).__name__}") from None

    configured_live = Path(deployment.data_dir).resolve()
    configured_backup = Path(deployment.backup_dir).resolve()
    configured_credentials = Path(deployment.cred_dir).resolve()
    if live_data_dir.resolve() != configured_live:
        raise RestoreError("--live-data-dir does not match configured CHRONOS_DATA_DIR")
    if backup_dir is not None and backup_dir.resolve() != configured_backup:
        raise RestoreError("--backup-dir does not match configured CHRONOS_BACKUP_DIR")
    if credentials_dir.resolve() != configured_credentials:
        raise RestoreError("--credentials-dir does not match configured CHRONOS_CREDENTIALS_DIR")
    if manifest.resolve() != backup.with_suffix(".json").resolve():
        raise RestoreError("--manifest must be the manifest paired with --backup")
    backup_dir = configured_backup
    if docker_host != ROOTFUL_DOCKER_HOST:
        raise RestoreError(f"--docker-host must be {ROOTFUL_DOCKER_HOST}")

    admission_ok = external_checks.get("admission_check") or (
        lambda: run_eternalctl(
            [
                "chronos-graph",
                "--config",
                str(config_path or deployment.config_path),
                "admission-check",
                "--action",
                "restore",
                "--image",
                image_id,
            ]
        )
    )
    verify_backup_ok = external_checks.get("verify_backup") or (
        lambda: run_eternalctl(
            [
                "chronos-graph",
                "--config",
                str(config_path or deployment.config_path),
                "verify-backup",
                str(backup),
            ]
        )
    )
    evidence["trusted_checks"] = {"tool": "eternalctl", "admission": "pending", "verify_backup": "pending"}

    try:
        operation_lock_context = deployment._op_lock()
        lock_context = operation_lock_context
        with lock_context:
            verify_isolation(restore_dir, live_data_dir, backup_dir)
            deployment.restore_acceptance_preflight(restore_dir, image_id, backup)
            identity = verify_backup_identity(backup, manifest, restore_dir, live_data_dir, backup_dir)
            evidence["backup_identity"] = identity

            # Trusted admission and backup verification are delegated, never reimplemented.
            admission_ok()
            evidence["trusted_checks"]["admission"] = "PASS"
            verify_backup_ok()
            evidence["trusted_checks"]["verify_backup"] = "PASS"

            identity_record = verify_daemon_identity(runner)
            evidence["daemon"] = identity_record

            assert_no_active_container(runner, restore_dir)

            container_name = CONTAINER_NAME_PREFIX + secrets.token_hex(4)
            evidence["container"] = {"name": container_name, "image": image_id, "pull": "never", "network": "none"}
            try:
                container_id = run_container(
                    runner,
                    container_name=container_name,
                    image_id=image_id,
                    restore_dir=restore_dir,
                    credentials_dir=credentials_dir,
                    client_script=Path(__file__).resolve().with_name(CLIENT_SCRIPT_NAME),
                    memory_limit=memory_limit,
                    cpus=cpus,
                    pids_limit=pids_limit,
                )
            except (RestoreError, subprocess.SubprocessError, OSError) as exc:
                # Failed create: no ownership evidence, so no removal by name (fail-closed).
                detail = str(exc) if isinstance(exc, RestoreError) else type(exc).__name__
                evidence["container"]["created"] = False
                evidence["container"]["error"] = detail
                evidence["container"]["cleanup"] = "skipped: no ownership evidence"
                evidence["results"].append(
                    {"id": "R01", "name": "isolated restore content verified", "status": "FAIL", "detail": f"create failed: {detail}"}
                )
                evidence["ok"] = False
                evidence["finished_at"] = _now()
                evidence_file.parent.mkdir(parents=True, exist_ok=True)
                _atomic_write(evidence_file, json.dumps(evidence, indent=2) + "\n")
                return 1, evidence

            evidence["container"]["container_id"] = container_id
            evidence["container"]["created"] = True
            try:
                ownership = verify_ownership(runner, container_id=container_id, container_name=container_name, image_id=image_id)
                evidence["container"]["ownership"] = {key: ownership[key] for key in ("config_image", "image", "created")}
            except (RestoreError, subprocess.SubprocessError, OSError) as exc:
                # Without confirmed ownership the container is never stopped or removed.
                detail = str(exc) if isinstance(exc, RestoreError) else type(exc).__name__
                evidence["container"]["cleanup"] = "skipped: ownership not confirmed"
                evidence["container"]["error"] = detail
                evidence["results"].append(
                    {
                        "id": "R01",
                        "name": "isolated restore content verified",
                        "status": "FAIL",
                        "detail": f"ownership not confirmed: {detail}",
                    }
                )
                evidence["ok"] = False
                evidence["finished_at"] = _now()
                evidence_file.parent.mkdir(parents=True, exist_ok=True)
                _atomic_write(evidence_file, json.dumps(evidence, indent=2) + "\n")
                return 1, evidence

            ok = False
            cleanup: dict = {"container_id": container_id, "skipped": True}
            try:
                health = wait_healthy(runner, container_id, ready_timeout)
                evidence["container"]["health"] = health
                probe = run_content_probe(
                    runner,
                    container_id=container_id,
                    marker=marker,
                    project=project,
                    top_k=top_k,
                    token=token,
                    http_timeout=http_timeout,
                    exec_timeout=exec_timeout,
                )
                ok, detail = evaluate_probe(probe, memory_id)
                evidence["probe"] = probe
                evidence["results"].append(
                    {"id": "R01", "name": "isolated restore content verified", "status": "PASS" if ok else "FAIL", "detail": detail}
                )
            except (RestoreError, subprocess.SubprocessError, OSError) as exc:
                detail = str(exc) if isinstance(exc, RestoreError) else type(exc).__name__
                evidence["results"].append(
                    {"id": "R01", "name": "isolated restore content verified", "status": "FAIL", "detail": detail}
                )
            finally:
                try:
                    cleanup = attempt_cleanup(runner, container_id)
                except (RestoreError, subprocess.SubprocessError, OSError) as exc:
                    detail = str(exc) if isinstance(exc, RestoreError) else type(exc).__name__
                    cleanup = {
                        "container_id": container_id,
                        "stopped": False,
                        "removed": False,
                        "failed": detail,
                    }
                evidence["container"]["cleanup"] = cleanup

            cleanup_record = cleanup if isinstance(cleanup, dict) else {}
            cleanup_failed = not (cleanup_record.get("stopped") and cleanup_record.get("removed")) or bool(cleanup_record.get("failed"))
            if cleanup_failed:
                evidence["results"].append(
                    {
                        "id": "R02",
                        "name": "cleanup completed without leaving the container",
                        "status": "FAIL",
                        "detail": "cleanup failed; the backup, restored database and evidence are preserved",
                    }
                )
            evidence["ok"] = ok and not cleanup_failed
    except Exception as exc:
        if any(base.__name__ == "EternalError" for base in exc.__class__.__mro__):
            raise RestoreError(f"eternalctl service lock or restore validation refused: {exc}") from None
        raise
    evidence["finished_at"] = _now()
    evidence_file.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(evidence_file, json.dumps(evidence, indent=2) + "\n")
    failures = [item for item in evidence["results"] if item["status"] != "PASS"]
    return (0 if not failures else 1), evidence


def _atomic_write(path: Path, text: str) -> None:
    """Replace ``path`` atomically: temp file 0600, fsync, rename, fsync dir."""
    tmp = path.parent / f".{path.name}.part"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _read_token_file(path: Path) -> str:
    if not path.is_absolute() or ".." in path.parts:
        raise RestoreError("token file path must be absolute and contain no '..' components")
    if path.is_symlink():
        raise RestoreError("token file must be a regular file (no symlinks or special files)")
    try:
        root = os.path.realpath(os.getcwd())
        resolved = os.path.realpath(path)
    except (OSError, RuntimeError) as exc:
        raise RestoreError(f"token file path cannot be resolved: {type(exc).__name__}") from None
    root_prefix = root if root.endswith(os.sep) else root + os.sep
    if resolved != root and not resolved.startswith(root_prefix):
        raise RestoreError("token file path must resolve inside the working directory")
    path = Path(resolved)
    try:
        info = path.lstat()
    except OSError as exc:
        raise RestoreError(f"token file unreadable: {type(exc).__name__}") from None
    if not stat_module.S_ISREG(info.st_mode):
        raise RestoreError("token file must be a regular file (no symlinks or special files)")
    if info.st_uid != os.getuid():
        raise RestoreError("token file must be owned by the invoking user")
    if info.st_mode & 0o777 != 0o600:
        raise RestoreError("token file must have mode 0600")
    return path.read_text(encoding="utf-8").strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "ChronosGraph restore content acceptance (isolated copy, fixed image; live service untouched). "
            "All file paths must resolve within the current working directory."
        )
    )
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True, help="backup manifest (.json) next to the backup")
    parser.add_argument("--restore-dir", type=Path, required=True, help="directory prepared by 'eternalctl chronos-graph restore'")
    parser.add_argument("--live-data-dir", type=Path, required=True, help="current CHRONOS_DATA_DIR (used only for isolation checks)")
    parser.add_argument("--backup-dir", type=Path, default=None, help="current CHRONOS_BACKUP_DIR (used only for isolation checks)")
    parser.add_argument("--credentials-dir", type=Path, required=True, help="credential registry directory (mounted read-only)")
    parser.add_argument("--image", required=True, help="admitted image ID, sha256:<full id>")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--token-file", type=Path, help="path to the token file (a 0600 regular file owned by the invoking user)")
    group.add_argument("--token-stdin", action="store_true", help="read the token from stdin, one line")
    parser.add_argument("--d4-evidence", type=Path, required=True, help="D-4 evidence JSON holding the marker and memory id")
    parser.add_argument("--evidence-file", type=Path, required=True, help="machine-readable result (must not exist)")
    parser.add_argument(
        "--docker-host",
        default=DEFAULT_DOCKER_HOST_PREFIX + "var/run/docker.sock",
        help="rootful daemon socket (unix:// only)",
    )
    parser.add_argument("--ready-timeout", type=float, default=DEFAULT_READY_TIMEOUT)
    parser.add_argument(
        "--http-timeout",
        type=float,
        default=DEFAULT_HTTP_TIMEOUT,
        help="in-container HTTP request timeout (finite and positive)",
    )
    parser.add_argument(
        "--exec-timeout",
        type=float,
        default=DEFAULT_EXEC_TIMEOUT,
        help="docker exec timeout; must exceed --http-timeout",
    )
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument("--memory-limit", default=DEFAULT_MEMORY_LIMIT)
    parser.add_argument("--cpus", default=DEFAULT_CPUS)
    parser.add_argument("--pids-limit", default=DEFAULT_PIDS_LIMIT)
    args = parser.parse_args(argv)

    try:
        if args.token_stdin:
            token = sys.stdin.readline().rstrip("\n")
            if not token:
                raise RestoreError("no token provided")
        else:
            token = _read_token_file(args.token_file)
        if not args.docker_host.startswith(DEFAULT_DOCKER_HOST_PREFIX) or len(args.docker_host) <= len(DEFAULT_DOCKER_HOST_PREFIX):
            raise RestoreError("--docker-host must be a unix:// socket path")
        if args.restore_dir.is_symlink() or args.live_data_dir.is_symlink() or (args.backup_dir and args.backup_dir.is_symlink()):
            raise RestoreError("restore, live-data or backup directories must not be symlinks")
        for name, value, pattern in (
            ("--memory-limit", args.memory_limit, MEMORY_LIMIT_PATTERN),
            ("--cpus", args.cpus, CPUS_PATTERN),
            ("--pids-limit", args.pids_limit, PIDS_PATTERN),
        ):
            if re.fullmatch(pattern, value) is None:
                raise RestoreError(f"{name} does not match {pattern!r}")
        args.backup = _check_path_arg("--backup", args.backup)
        args.manifest = _check_path_arg("--manifest", args.manifest)
        args.restore_dir = _check_path_arg("--restore-dir", args.restore_dir)
        args.live_data_dir = _check_path_arg("--live-data-dir", args.live_data_dir)
        args.backup_dir = _check_path_arg("--backup-dir", args.backup_dir)
        args.credentials_dir = _check_path_arg("--credentials-dir", args.credentials_dir)
        args.d4_evidence = _check_path_arg("--d4-evidence", args.d4_evidence)
        args.evidence_file = _check_path_arg("--evidence-file", args.evidence_file)
        args.token_file = _check_path_arg("--token-file", args.token_file)
        ready_timeout = _validate_timeout("--ready-timeout", args.ready_timeout)
        http_timeout = _validate_timeout("--http-timeout", args.http_timeout)
        exec_timeout = _validate_timeout("--exec-timeout", args.exec_timeout)
        if exec_timeout <= http_timeout:
            raise RestoreError("--exec-timeout must exceed --http-timeout")
        if not 1 <= args.top_k <= 50:
            raise RestoreError("--top-k must be between 1 and 50")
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
            ready_timeout=ready_timeout,
            http_timeout=http_timeout,
            exec_timeout=exec_timeout,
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
