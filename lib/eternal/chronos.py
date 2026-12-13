"""ChronosGraph remote MCP deployment (upstream v3.3.1 remote contract).

Upstream owns protocol, authentication, authorization, storage and migration
semantics. This module owns: artifact build/pinning, host preflight, the
Compose lifecycle, credential-registry file operations, backups, isolated
restore, schema-aware rollback, runtime egress guard and ingress checks.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import stat
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import ops
from .common import (
    REPO_ROOT,
    Checks,
    EternalError,
    KeySpec,
    Runner,
    atomic_write,
    check_free_space,
    check_local_fs,
    check_owner_mode,
    ensure_dir,
    free_bytes,
    info,
    is_image_id,
    is_sha256_hex,
    load_json,
    operation_lock,
    parse_env_file,
    sha256_file,
)
from .policy import POLICY_PATH, AdmissionContext, require_admission

SERVICE = "chronos-graph"
DEPLOY_DIR = REPO_ROOT / "deployments" / SERVICE
COMPOSE_FILE = DEPLOY_DIR / "compose.yaml"
LOCK_FILE = DEPLOY_DIR / "artifact.lock.json"
PROJECT = "eternal-chronos-graph"
CONTAINER_SERVICE = "chronos-remote"
RUNTIME_UID = 10001
RUNTIME_GID = 10001
DB_NAME = "memories.db"
REGISTRY_NAME = "registry.json"
REMOTE_TOOLS = frozenset({"memory_save", "memory_search"})
PROJECT_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_CRED_FIELDS = frozenset({"id", "principal", "token_sha256", "project", "tools", "expires_at", "revoked"})

_ABS = r"/[^\s,]*"
_HOSTPORT = r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?:[0-9]{1,5}"

CONFIG_SCHEMA: dict[str, KeySpec] = {
    "ETERNAL_SERVICE_ID": KeySpec(pattern=SERVICE),
    "ETERNAL_ENVIRONMENT_ID": KeySpec(pattern=r"[a-z0-9][a-z0-9-]{0,62}"),
    "ETERNAL_HOST_ID": KeySpec(pattern=r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}"),
    "ETERNAL_ADMISSION_FILE": KeySpec(pattern=_ABS),
    "CHRONOS_STATE_DIR": KeySpec(pattern=_ABS),
    "CHRONOS_DATA_DIR": KeySpec(pattern=_ABS),
    "CHRONOS_BACKUP_DIR": KeySpec(pattern=_ABS),
    "CHRONOS_CREDENTIALS_DIR": KeySpec(pattern=_ABS),
    "CHRONOS_BIND_PORT": KeySpec(required=False, default="8765", pattern=r"[0-9]{2,5}"),
    "CHRONOS_INGRESS_HOSTS": KeySpec(required=False, default="", pattern=rf"{_HOSTPORT}(,{_HOSTPORT})*"),
    "CHRONOS_ALLOWED_ORIGINS": KeySpec(required=False, default="", pattern=r"https://[^\s,]+(,https://[^\s,]+)*"),
    "CHRONOS_TS_HTTPS_PORT": KeySpec(required=False, default="8443", pattern=r"443|8443|10000"),
    "CHRONOS_MAX_CONCURRENT_REQUESTS": KeySpec(required=False, default="8", pattern=r"[1-8]"),
    "CHRONOS_MEM_LIMIT": KeySpec(required=False, default="6g", pattern=r"[0-9]+[mg]"),
    "CHRONOS_CPUS": KeySpec(required=False, default="4", pattern=r"[0-9]+(\.[0-9]+)?"),
    "CHRONOS_PIDS_LIMIT": KeySpec(required=False, default="512", pattern=r"[0-9]{2,5}"),
    "CHRONOS_LOG_MAX_SIZE": KeySpec(required=False, default="10m", pattern=r"[0-9]+[km]"),
    "CHRONOS_LOG_MAX_FILE": KeySpec(required=False, default="5", pattern=r"[1-9][0-9]?"),
    "CHRONOS_BRIDGE_NAME": KeySpec(required=False, default="br-eternal-cg", pattern=r"br-[a-z0-9-]{1,12}"),
    "CHRONOS_NETWORK_SUBNET": KeySpec(required=False, default="172.31.250.0/29", pattern=r"[0-9]{1,3}(\.[0-9]{1,3}){3}/(2[4-9]|30)"),
    "CHRONOS_MIN_FREE_GIB_BUILD": KeySpec(required=False, default="25", pattern=r"[0-9]+"),
    "CHRONOS_MIN_FREE_GIB_RUN": KeySpec(required=False, default="5", pattern=r"[0-9]+"),
    "CHRONOS_READY_TIMEOUT_SECONDS": KeySpec(required=False, default="300", pattern=r"[0-9]{2,4}"),
}


@dataclass
class Host:
    """Host interactions, injectable for fixture tests."""

    runner: Runner = field(default_factory=Runner)
    mountinfo: Path = Path("/proc/self/mountinfo")
    free_fn: Callable[[Path], int] = free_bytes
    hostname: str | None = None
    policy_path: Path = POLICY_PATH
    chown: Callable[[Path, int, int], None] = os.chown
    euid: Callable[[], int] = os.geteuid
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    probe: Callable[..., ops.Probe] = ops.http_probe
    # Identities are fixed by the upstream image; injectable only for fixture tests.
    root_uid: int = 0
    runtime_uid: int = RUNTIME_UID
    runtime_gid: int = RUNTIME_GID


# --------------------------------------------------------------------------
# Credential registry (mirrors upstream src/context_store/remote/credentials.py)
# --------------------------------------------------------------------------


def validate_registry_doc(doc: Any) -> list[str]:
    """Validate a registry document with the upstream v3.3.1 schema rules."""
    errors: list[str] = []
    if not isinstance(doc, dict) or doc.get("version") != 1:
        return ["registry version must be 1"]
    projects_raw, creds = doc.get("projects"), doc.get("credentials")
    if not isinstance(projects_raw, list) or not isinstance(creds, list):
        return ["registry must contain 'projects' and 'credentials' lists"]
    projects = {p for p in projects_raw if isinstance(p, str)}
    for project in projects:
        if not PROJECT_PATTERN.match(project):
            errors.append("a project name is not normalized")
    ids: set[str] = set()
    hashes: set[str] = set()
    for index, raw in enumerate(creds):
        label = f"credential #{index}"
        if not isinstance(raw, dict) or set(raw) != _CRED_FIELDS:
            errors.append(f"{label} must have exactly the fields {sorted(_CRED_FIELDS)}")
            continue
        if not (isinstance(raw["id"], str) and raw["id"] and isinstance(raw["principal"], str) and raw["principal"]):
            errors.append(f"{label} id/principal invalid")
        if not (isinstance(raw["token_sha256"], str) and is_sha256_hex(raw["token_sha256"])):
            errors.append(f"{label} token_sha256 must be 64 lowercase hex characters")
        project = raw["project"]
        if not (isinstance(project, str) and PROJECT_PATTERN.match(project) and project in projects):
            errors.append(f"{label} project invalid or not listed in projects")
        tools = raw["tools"]
        if not (isinstance(tools, list) and tools and all(isinstance(t, str) for t in tools) and set(tools) <= REMOTE_TOOLS):
            errors.append(f"{label} tools must be a non-empty subset of {sorted(REMOTE_TOOLS)}")
        if not isinstance(raw["revoked"], bool):
            errors.append(f"{label} revoked must be boolean")
        try:
            expires = datetime.fromisoformat(raw["expires_at"]) if isinstance(raw["expires_at"], str) else None
        except ValueError:
            expires = None
        if expires is None or expires.tzinfo is None:
            errors.append(f"{label} expires_at must be ISO 8601 with a timezone")
        credential_id, token_hash = raw["id"], raw["token_sha256"]
        if isinstance(credential_id, str):
            if credential_id in ids:
                errors.append(f"{label} duplicates an id or token hash")
            ids.add(credential_id)
        if isinstance(token_hash, str):
            if token_hash in hashes:
                errors.append(f"{label} duplicates an id or token hash")
            hashes.add(token_hash)
    return errors


# --------------------------------------------------------------------------
# Deployment
# --------------------------------------------------------------------------


class ChronosDeployment:
    def __init__(self, config_path: Path, host: Host | None = None) -> None:
        self.config_path = config_path
        self.cfg = parse_env_file(config_path, CONFIG_SCHEMA)
        self.host = host or Host()
        self.lock = load_json(LOCK_FILE, "artifact lock")
        self.state_dir = Path(self.cfg["CHRONOS_STATE_DIR"])
        self.data_dir = Path(self.cfg["CHRONOS_DATA_DIR"])
        self.backup_dir = Path(self.cfg["CHRONOS_BACKUP_DIR"])
        self.cred_dir = Path(self.cfg["CHRONOS_CREDENTIALS_DIR"])
        self.registry = self.cred_dir / REGISTRY_NAME
        self.state = ops.StateFile(self.state_dir / "state.json")
        self.bind_port = int(self.cfg["CHRONOS_BIND_PORT"])
        self._validate_config_relations()

    # ---- configuration -------------------------------------------------

    def _validate_config_relations(self) -> None:
        errors: list[str] = []
        if not 1024 <= self.bind_port <= 65535:
            errors.append("CHRONOS_BIND_PORT must be 1024-65535")
        paths = {
            "CHRONOS_STATE_DIR": self.state_dir,
            "CHRONOS_DATA_DIR": self.data_dir,
            "CHRONOS_BACKUP_DIR": self.backup_dir,
            "CHRONOS_CREDENTIALS_DIR": self.cred_dir,
        }
        # State may contain data/ and backups/; every other pair must be disjoint.
        allowed_children = {"CHRONOS_DATA_DIR", "CHRONOS_BACKUP_DIR"}
        names = list(paths)
        for i, a in enumerate(names):
            for b in names[i + 1 :]:
                a_inside_b = ops.path_inside(paths[a], paths[b])
                b_inside_a = ops.path_inside(paths[b], paths[a])
                allowed = (
                    a == "CHRONOS_STATE_DIR" and b in allowed_children and b_inside_a and not a_inside_b
                ) or (b == "CHRONOS_STATE_DIR" and a in allowed_children and a_inside_b and not b_inside_a)
                if (a_inside_b or b_inside_a) and not allowed:
                    errors.append(f"{a} and {b} must not overlap")
        if ops.path_inside(self.cred_dir, REPO_ROOT) or ops.path_inside(self.data_dir, REPO_ROOT):
            errors.append("state and credentials must live outside the Git working tree")
        if errors:
            raise EternalError("invalid configuration: " + "; ".join(errors))

    def remote_allowed_hosts(self) -> str:
        hosts = ["127.0.0.1:*"]
        hosts += [h for h in self.cfg["CHRONOS_INGRESS_HOSTS"].split(",") if h]
        return ",".join(hosts)

    def image_tag(self, commit: str | None = None) -> str:
        commit = commit or self.lock["source"]["commit"]
        return f"{self.lock['build']['imageRepository']}:{commit[:12]}"

    def compose_env(self, image_tag: str) -> dict[str, str]:
        c = self.cfg
        return {
            "DOCKER_HOST": "unix:///var/run/docker.sock",
            "CHRONOS_IMAGE": image_tag,
            "CHRONOS_REMOTE_ALLOWED_HOSTS": self.remote_allowed_hosts(),
            "CHRONOS_ALLOWED_ORIGINS": c["CHRONOS_ALLOWED_ORIGINS"],
            "CHRONOS_MAX_CONCURRENT_REQUESTS": c["CHRONOS_MAX_CONCURRENT_REQUESTS"],
            "CHRONOS_BIND_PORT": c["CHRONOS_BIND_PORT"],
            "CHRONOS_DATA_DIR": str(self.data_dir),
            "CHRONOS_CREDENTIALS_DIR": str(self.cred_dir),
            "CHRONOS_MEM_LIMIT": c["CHRONOS_MEM_LIMIT"],
            "CHRONOS_CPUS": c["CHRONOS_CPUS"],
            "CHRONOS_PIDS_LIMIT": c["CHRONOS_PIDS_LIMIT"],
            "CHRONOS_LOG_MAX_SIZE": c["CHRONOS_LOG_MAX_SIZE"],
            "CHRONOS_LOG_MAX_FILE": c["CHRONOS_LOG_MAX_FILE"],
            "CHRONOS_BRIDGE_NAME": c["CHRONOS_BRIDGE_NAME"],
            "CHRONOS_NETWORK_SUBNET": c["CHRONOS_NETWORK_SUBNET"],
        }

    def compose(self, image_tag: str, *args: str, check: bool = True, capture: bool = True) -> Any:
        argv = ["docker", "compose", "--project-name", PROJECT, "-f", str(COMPOSE_FILE), *args]
        return self.host.runner.run(argv, env=self.compose_env(image_tag), check=check, capture=capture)

    def _admit(self, action: str, image_id: str | None = None) -> None:
        require_admission(
            Path(self.cfg["ETERNAL_ADMISSION_FILE"]),
            AdmissionContext(
                service=SERVICE,
                environment=self.cfg["ETERNAL_ENVIRONMENT_ID"],
                host_id=self.cfg["ETERNAL_HOST_ID"],
                action=action,
                image_id=image_id,
            ),
            policy_path=self.host.policy_path,
            hostname=self.host.hostname,
        )

    def _op_lock(self) -> Any:
        return operation_lock(self.state_dir / ".eternalctl.lock")

    # ---- preflight -----------------------------------------------------

    def check_registry(self, checks: Checks) -> None:
        dir_st = check_owner_mode(checks, self.cred_dir, "credentials directory", forbid_bits=stat.S_IWOTH | stat.S_IWGRP)
        if dir_st is not None:
            checks.require(
                dir_st.st_uid == self.host.root_uid, "credentials directory owned by root", "credentials directory must be owned by root"
            )
            searchable = (dir_st.st_uid == self.host.runtime_uid and dir_st.st_mode & stat.S_IXUSR) or (
                dir_st.st_gid == self.host.runtime_gid and dir_st.st_mode & stat.S_IXGRP
            )
            checks.require(
                bool(searchable),
                "credentials directory searchable by UID 10001",
                "credentials directory is not searchable by UID/GID 10001",
            )
        st = check_owner_mode(
            checks, self.registry, "credential registry", kind="file", forbid_bits=stat.S_IWGRP | stat.S_IWOTH | stat.S_IROTH
        )
        if st is None:
            return
        checks.require(
            st.st_uid in (self.host.root_uid, self.host.runtime_uid),
            "credential registry owner is root or 10001",
            "credential registry must be owned by root or UID 10001",
        )
        readable = st.st_uid == self.host.runtime_uid or (st.st_gid == self.host.runtime_gid and st.st_mode & stat.S_IRGRP)
        checks.require(bool(readable), "registry readable by UID 10001", "registry is not readable by UID/GID 10001")
        try:
            doc = json.loads(self.registry.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            checks.fail("credential registry is unreadable or malformed (service would report not-ready)")
            return
        errors = validate_registry_doc(doc)
        if errors:
            checks.fail("credential registry schema invalid: " + "; ".join(errors))
        else:
            if any(re.fullmatch(r"(.)\1{63}", c["token_sha256"]) for c in doc["credentials"]):
                checks.fail("credential registry contains a dummy example hash")
            active = [c for c in doc["credentials"] if not c["revoked"]]
            checks.require(bool(active), "registry has at least one active credential", "registry has no active credential")

    def check_egress_guard(self, checks: Checks) -> None:
        bridge = self.cfg["CHRONOS_BRIDGE_NAME"]
        runner = self.host.runner
        if runner.which("iptables") is None:
            checks.fail("iptables not found; runtime no-egress cannot be enforced")
            return
        rules_by_chain: dict[str, list[str]] = {}
        for chain in ("FORWARD", "DOCKER-USER", "INPUT"):
            result = runner.run(["iptables", "-S", chain], check=False)
            if result.returncode != 0:
                checks.fail(f"UNKNOWN: cannot inspect iptables chain {chain}; egress enforcement is unverified")
                continue
            rules_by_chain[chain] = [
                line for line in result.stdout.splitlines() if line.split()[:2] == ["-A", chain]
            ]

        forward = rules_by_chain.get("FORWARD")
        if forward is not None:
            checks.require(
                bool(forward) and forward[0].split() == ["-A", "FORWARD", "-j", "DOCKER-USER"],
                "DOCKER-USER is first in FORWARD",
                "egress guard is unreachable: FORWARD does not enter DOCKER-USER first",
            )

        for chain in ("DOCKER-USER", "INPUT"):
            if chain not in rules_by_chain:
                continue
            expected = _guard_rule_spec(chain, bridge)
            matches = [line for line in rules_by_chain[chain] if line.split() == expected]
            similar = [
                line for line in rules_by_chain[chain]
                if _is_guard_rule(line, chain, bridge) and line.split() != expected
            ]
            checks.require(
                not similar and len(matches) == 1 and bool(rules_by_chain[chain]) and rules_by_chain[chain][0].split() == expected,
                f"egress guard is first and unique in {chain} for {bridge}",
                f"egress guard is missing, duplicated, preempted, or malformed in {chain} for {bridge}",
            )

    def preflight(self, *, for_build: bool = False, check_egress: bool = True) -> Checks:
        checks = Checks()
        runner = self.host.runner
        checks.require(runner.which("docker") is not None, "docker CLI present", "docker CLI not found")
        checks.require(
            self.cfg["ETERNAL_HOST_ID"] == (self.host.hostname or __import__("socket").gethostname()),
            "host identity matches",
            "ETERNAL_HOST_ID does not match this host",
        )
        if ops.path_inside(self.config_path, REPO_ROOT):
            checks.fail("host configuration must live outside the Git working tree")
        check_owner_mode(checks, self.state_dir, "state directory", uid=self.host.root_uid, forbid_bits=0o077)
        if for_build:
            docker_root = self._docker_root(checks)
            if docker_root is not None:
                check_free_space(checks, docker_root, "Docker root", float(self.cfg["CHRONOS_MIN_FREE_GIB_BUILD"]), self.host.free_fn)
            check_free_space(checks, self.state_dir, "state directory", 1.0, self.host.free_fn)
            return checks
        check_owner_mode(checks, self.data_dir, "data directory", uid=self.host.runtime_uid, gid=self.host.runtime_gid, mode=0o700)
        check_local_fs(checks, self.data_dir, "data directory", mountinfo=self.host.mountinfo)
        check_free_space(checks, self.data_dir, "data directory", float(self.cfg["CHRONOS_MIN_FREE_GIB_RUN"]), self.host.free_fn)
        db = self.data_dir / DB_NAME
        if db.exists():
            check_owner_mode(
                checks, db, "database file", uid=self.host.runtime_uid, gid=self.host.runtime_gid, kind="file", forbid_bits=0o077
            )
        check_owner_mode(checks, self.backup_dir, "backup directory", uid=self.host.root_uid, mode=0o700)
        self.check_registry(checks)
        if check_egress:
            self.check_egress_guard(checks)
        return checks

    def _docker_root(self, checks: Checks) -> Path | None:
        result = self.host.runner.run(["docker", "info", "--format", "{{.DockerRootDir}}"], check=False)
        root = result.stdout.strip()
        if result.returncode != 0 or not root.startswith("/"):
            checks.fail("Docker root directory cannot be determined")
            return None
        return Path(root)

    # ---- artifact ------------------------------------------------------

    def build(self) -> str:
        self._admit("build")
        with self._op_lock():
            self.preflight(for_build=True).raise_if_failed()
            src = self._fetch_source()
            schema = self._verify_source(src)
            build = self.lock["build"]
            commit = self.lock["source"]["commit"]
            tag = self.image_tag()
            info(f"building {tag} from {commit} (large download; see artifact lock destinations)")
            self.host.runner.run(
                [
                    "docker",
                    "build",
                    "-f",
                    str(src / build["dockerfile"]),
                    "--build-arg",
                    f"MODEL_REVISION={build['modelRevision']}",
                    "--label",
                    f"io.eternal.source-commit={commit}",
                    "--label",
                    f"io.eternal.model-revision={build['modelRevision']}",
                    "--label",
                    f"io.eternal.schema-versions={','.join(schema)}",
                    "-t",
                    tag,
                    str(src),
                ],
                capture=False,
            )
            image_id = self.image_id_of(tag)
            if image_id is None:
                raise EternalError("built image cannot be inspected")
            data = self.state.load()
            data["artifacts"][image_id] = {
                "tag": tag,
                "commit": commit,
                "modelRevision": build["modelRevision"],
                "schemaVersions": schema,
                "builtAt": ops.utc_iso(),
            }
            self.state.record(data, "build", imageId=image_id, commit=commit)
            self.state.save(data)
            print(image_id)
            info("record this image ID in the admission record (artifact.approvedImageIds) after review")
            return image_id

    def _fetch_source(self) -> Path:
        commit = self.lock["source"]["commit"]
        src = self.state_dir / "build" / commit
        git = self.host.runner
        if src.exists():
            shutil.rmtree(src)
        src.mkdir(parents=True)
        git.run(["git", "-C", str(src), "init", "-q"])
        git.run(["git", "-C", str(src), "fetch", "-q", "--depth", "1", self.lock["source"]["repository"], commit])
        git.run(["git", "-C", str(src), "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", "FETCH_HEAD"])
        head = git.run(["git", "-C", str(src), "rev-parse", "HEAD"]).stdout.strip()
        if head != commit:
            raise EternalError("fetched source does not match the pinned commit")
        return src

    def _verify_source(self, src: Path) -> list[str]:
        dockerfile = (src / self.lock["build"]["dockerfile"]).read_text(encoding="utf-8")
        froms = [line.split()[1] for line in dockerfile.splitlines() if line.startswith("FROM ")]
        if not froms or any(ref != self.lock["build"]["baseImage"] for ref in froms):
            raise EternalError("upstream Dockerfile base image does not match the pinned digest")
        if "USER 10001:10001" not in dockerfile or "HF_HUB_OFFLINE=1" not in dockerfile:
            raise EternalError("upstream Dockerfile no longer matches the admitted runtime contract")
        migrations = src / "src" / "context_store" / "storage" / "migrations" / "sqlite"
        schema = sorted(p.name for p in migrations.glob("*.sql"))
        if not schema:
            raise EternalError("cannot determine the artifact schema version set")
        return schema

    def image_id_of(self, tag: str) -> str | None:
        result = self.host.runner.run(["docker", "image", "inspect", "--format", "{{.Id}}", tag], check=False)
        value = result.stdout.strip()
        return value if result.returncode == 0 and is_image_id(value) else None

    def _artifact(self, data: dict[str, Any], image_id: str) -> dict[str, Any]:
        artifact = data["artifacts"].get(image_id)
        if not isinstance(artifact, dict):
            raise EternalError("image is not a recorded local build artifact")
        return artifact

    # ---- lifecycle -----------------------------------------------------

    def running_container(self, tag: str) -> str | None:
        result = self.compose(tag, "ps", "-q", CONTAINER_SERVICE, check=False)
        if result.returncode != 0:
            raise EternalError("container listing failed; running state is unknown")
        cid = result.stdout.strip()
        return cid or None

    def start(self, image_id: str | None = None) -> None:
        with self._op_lock():
            data = self.state.load()
            target = image_id or data.get("current")
            if not isinstance(target, str) or not is_image_id(target):
                raise EternalError("no artifact selected; pass --image <sha256:...> from a recorded build")
            self._admit("start", target)
            self._start_locked(data, target)

    def _start_locked(self, data: dict[str, Any], image_id: str) -> None:
        artifact = self._validate_start_locked(data, image_id)
        tag = artifact["tag"]
        self.compose(tag, "up", "-d", "--no-build", "--pull", "never", "--remove-orphans")
        cid = self.running_container(tag)
        running_image = (
            self.host.runner.run(["docker", "inspect", "--format", "{{.Image}}", cid], check=False).stdout.strip() if cid else ""
        )
        if running_image != image_id:
            stopped = self.compose(tag, "down", "--timeout", "60", check=False)
            if stopped.returncode != 0:
                raise EternalError(
                    "running container image does not match the admitted image; stop failed and container may remain running"
                )
            raise EternalError("running container image does not match the admitted image; stopped")
        if data.get("current") != image_id:
            data["previous"], data["current"] = data.get("current"), image_id
        self.state.record(data, "start", imageId=image_id)
        self.state.save(data)
        self.wait_ready()

    def _validate_start_locked(self, data: dict[str, Any], image_id: str) -> dict[str, Any]:
        artifact = self._artifact(data, image_id)
        self.preflight().raise_if_failed()
        tag = artifact["tag"]
        if self.image_id_of(tag) != image_id:
            raise EternalError("local image tag does not resolve to the admitted image ID")
        return artifact

    def wait_ready(self) -> None:
        timeout = float(self.cfg["CHRONOS_READY_TIMEOUT_SECONDS"])
        ready = ops.wait_until(
            lambda: self.host.probe(self.bind_port, "/readyz").status == 200,
            timeout=timeout,
            sleep=self.host.sleep,
            clock=self.host.clock,
        )
        if not ready:
            raise EternalError(
                "service did not become ready (upstream denies traffic while not ready); "
                "inspect 'status' and container logs; no automatic rollback was performed"
            )
        info("ready")

    def stop(self) -> None:
        with self._op_lock():
            data = self.state.load()
            tag = self._current_tag(data)
            # Stop is always allowed (fail-safe); no admission required.
            self.compose(tag, "down", "--timeout", "60")
            data_ = self.state.load()
            self.state.record(data_, "stop")
            self.state.save(data_)

    def restart(self) -> None:
        with self._op_lock():
            data = self.state.load()
            current = data.get("current")
            if not isinstance(current, str):
                raise EternalError("no current artifact recorded")
            self._admit("restart", current)
            self._validate_start_locked(data, current)
            self.compose(self._current_tag(data), "down", "--timeout", "60")
            self._start_locked(data, current)

    def _current_tag(self, data: dict[str, Any]) -> str:
        current = data.get("current")
        if isinstance(current, str) and current in data["artifacts"]:
            return data["artifacts"][current]["tag"]
        return self.image_tag()

    def status(self) -> dict[str, Any]:
        data = self.state.load()
        tag = self._current_tag(data)
        report: dict[str, Any] = {
            "service": SERVICE,
            "environment": self.cfg["ETERNAL_ENVIRONMENT_ID"],
            "current": data.get("current"),
            "previous": data.get("previous"),
        }
        cid = self.running_container(tag)
        report["container"] = "running" if cid else "absent"
        live = self.host.probe(self.bind_port, "/healthz")
        ready = self.host.probe(self.bind_port, "/readyz")
        report["healthz"] = live.status
        report["readyz"] = ready.status
        checks = Checks()
        self.check_egress_guard(checks)
        report["egressGuard"] = "ok" if not checks.failures else checks.failures
        return report

    def health(self) -> bool:
        live = self.host.probe(self.bind_port, "/healthz")
        ready = self.host.probe(self.bind_port, "/readyz")
        print(json.dumps({"healthz": live.status, "readyz": ready.status}))
        return live.status == 200 and ready.status == 200

    # ---- egress guard / ingress -----------------------------------------

    def egress_guard_rules(self) -> list[list[str]]:
        bridge = self.cfg["CHRONOS_BRIDGE_NAME"]
        match = ["-m", "conntrack", "!", "--ctstate", "RELATED,ESTABLISHED", "-j", "DROP"]
        return [["DOCKER-USER", "-i", bridge, *match], ["INPUT", "-i", bridge, *match]]

    def egress_guard_apply(self) -> None:
        if self.host.euid() != 0:
            raise EternalError("egress-guard apply must run as root on the target host")
        self._admit("start", self.state.load().get("current"))
        inspected: dict[str, list[str]] = {}
        for chain in ("FORWARD", "DOCKER-USER", "INPUT"):
            result = self.host.runner.run(["iptables", "-S", chain], check=False)
            if result.returncode != 0:
                raise EternalError(f"cannot inspect iptables chain {chain}; refusing to apply an unverifiable guard")
            inspected[chain] = [
                line for line in result.stdout.splitlines() if line.split()[:2] == ["-A", chain]
            ]
        if not inspected["FORWARD"] or inspected["FORWARD"][0].split() != ["-A", "FORWARD", "-j", "DOCKER-USER"]:
            raise EternalError("DOCKER-USER is not first in FORWARD; refusing an ineffective egress guard")

        rules = self.egress_guard_rules()
        for rule in rules:
            chain, spec = rule[0], rule[1:]
            expected = ["-A", chain, *spec]
            if any(
                _is_guard_rule(line, chain, self.cfg["CHRONOS_BRIDGE_NAME"]) and line.split() != expected
                for line in inspected[chain]
            ):
                raise EternalError(f"unrecognized Eternal-like rule in {chain}; refusing to replace firewall state")

        for rule in rules:
            chain, spec = rule[0], rule[1:]
            expected = ["-A", chain, *spec]
            existing = inspected[chain]
            matching_positions = [index for index, line in enumerate(existing) if line.split() == expected]
            if len(matching_positions) == 1 and matching_positions[0] == 0:
                continue
            if not matching_positions or matching_positions[0] != 0:
                self.host.runner.run(["iptables", "-I", chain, "1", *spec])
                matching_positions = [index + 1 for index in matching_positions]
            for position in reversed(matching_positions[1:] if matching_positions and matching_positions[0] == 0 else matching_positions):
                self.host.runner.run(["iptables", "-D", chain, str(position + 1)])

        checks = Checks()
        self.check_egress_guard(checks)
        checks.raise_if_failed()
        info("egress guard applied (not persistent across reboot; re-run before start)")

    def ingress_plan(self) -> list[str]:
        return ops.tailscale_serve_plan(int(self.cfg["CHRONOS_TS_HTTPS_PORT"]), self.bind_port)

    def ingress_check(self) -> tuple[bool, list[str]]:
        return ops.check_tailscale_serve(
            self.host.runner,
            int(self.cfg["CHRONOS_TS_HTTPS_PORT"]),
            self.bind_port,
            self.cfg["CHRONOS_INGRESS_HOSTS"].split(","),
        )

    # ---- credentials ---------------------------------------------------

    def _load_registry(self) -> dict[str, Any]:
        doc = load_json(self.registry, "credential registry")
        errors = validate_registry_doc(doc)
        if errors:
            raise EternalError("existing registry is invalid: " + "; ".join(errors))
        return doc

    def _write_registry(self, doc: dict[str, Any]) -> None:
        errors = validate_registry_doc(doc)
        if errors:
            raise EternalError("refusing to write an invalid registry: " + "; ".join(errors))
        content = json.dumps(doc, indent=2, sort_keys=True) + "\n"
        atomic_write(self.registry, content, mode=0o440, uid=self.host.root_uid, gid=self.host.runtime_gid)

    def credentials_init(self, projects: Sequence[str]) -> None:
        self._require_root_admit("credentials")
        with self._op_lock():
            if self.registry.exists():
                raise EternalError("registry already exists; use add/revoke/remove")
            ensure_dir(self.cred_dir, mode=0o750, uid=self.host.root_uid, gid=self.host.runtime_gid)
            self._write_registry({"version": 1, "projects": sorted(set(projects)), "credentials": []})

    def credentials_add(
        self, *, cred_id: str, principal: str, project: str, tools: Sequence[str], expires_at: str, token_sha256: str
    ) -> None:
        self._require_root_admit("credentials")
        if not is_sha256_hex(token_sha256):
            raise EternalError("token hash must be 64 lowercase hex characters (never pass the raw token)")
        with self._op_lock():
            doc = self._load_registry()
            if project not in doc["projects"]:
                doc["projects"] = sorted({*doc["projects"], project})
            doc["credentials"].append(
                {
                    "id": cred_id,
                    "principal": principal,
                    "token_sha256": token_sha256,
                    "project": project,
                    "tools": sorted(set(tools)),
                    "expires_at": expires_at,
                    "revoked": False,
                }
            )
            self._write_registry(doc)

    def credentials_revoke(self, cred_id: str) -> None:
        self._require_root_admit("credentials")
        with self._op_lock():
            doc = self._load_registry()
            found = False
            for cred in doc["credentials"]:
                if cred["id"] == cred_id:
                    cred["revoked"] = True
                    found = True
            if not found:
                raise EternalError("credential id not found")
            self._write_registry(doc)

    def credentials_remove(self, cred_id: str) -> None:
        self._require_root_admit("credentials")
        with self._op_lock():
            doc = self._load_registry()
            before = len(doc["credentials"])
            doc["credentials"] = [c for c in doc["credentials"] if c["id"] != cred_id]
            if len(doc["credentials"]) == before:
                raise EternalError("credential id not found")
            self._write_registry(doc)

    def _require_root_admit(self, action: str) -> None:
        if self.host.euid() != 0:
            raise EternalError(f"{action} must run as root on the target host")
        self._admit(action)

    # ---- backup / restore ----------------------------------------------

    def backup(self, label: str = "manual") -> Path:
        with self._op_lock():
            return self._backup_locked(label)

    def _backup_locked(self, label: str) -> Path:
        if not re.fullmatch(r"[a-z0-9-]{1,32}", label):
            raise EternalError("backup label must match [a-z0-9-]{1,32}")
        checks = Checks()
        check_owner_mode(checks, self.backup_dir, "backup directory", uid=self.host.root_uid, mode=0o700)
        db = self.data_dir / DB_NAME
        size = db.stat().st_size if db.exists() else 0
        if not db.exists():
            checks.fail("database file does not exist; nothing to back up")
        needed = (size * 1.2 + 64 * 1024**2) / 1024**3
        check_free_space(checks, self.backup_dir, "backup directory", needed, self.host.free_fn)
        check_free_space(checks, self.data_dir, "data directory", needed, self.host.free_fn)
        checks.raise_if_failed()
        data = self.state.load()
        tag = self._current_tag(data)
        base_name = f"chronos-{ops.utc_stamp()}-{label}"
        collision = 0
        is_running = self.running_container(tag)
        while True:
            name = f"{base_name}-{collision}.db" if collision else f"{base_name}.db"
            dest = self.backup_dir / name
            if dest.exists() or dest.with_suffix(".json").exists():
                collision += 1
                continue
            try:
                if is_running:
                    staging = self.data_dir / f".eternal-backup-{name}"
                    # Upstream online backup API on a separate read-only connection, inside the container.
                    self.compose(
                        tag,
                        "exec",
                        "-T",
                        CONTAINER_SERVICE,
                        "context-store-remote",
                        "backup",
                        "--output",
                        f"/data/{staging.name}",
                    )
                    if not staging.is_file():
                        raise EternalError("upstream backup did not produce the expected file")
                    try:
                        _copy_fsync(staging, dest)
                    finally:
                        staging.unlink(missing_ok=True)
                    method = "online-upstream"
                else:
                    _sqlite_backup(db, dest)
                    method = "offline-sqlite-backup-api"
            except FileExistsError:
                collision += 1
                continue
            break
        os.chmod(dest, 0o600)
        manifest = self._verify_backup_file(dest)
        manifest.update({"method": method, "sourceImageId": data.get("current"), "createdAt": ops.utc_iso()})
        atomic_write(dest.with_suffix(".json"), json.dumps(manifest, indent=2, sort_keys=True) + "\n", mode=0o600)
        self.state.record(data, "backup", file=name, method=method)
        self.state.save(data)
        print(str(dest))
        return dest

    def _verify_backup_file(self, path: Path) -> dict[str, Any]:
        schema = read_schema_versions(path)
        return {"file": path.name, "sha256": sha256_file(path), "bytes": path.stat().st_size, "schemaVersions": schema}

    def verify_backup(self, path: Path) -> dict[str, Any]:
        manifest = load_json(path.with_suffix(".json"), "backup manifest")
        if not isinstance(manifest, dict) or manifest.get("file") != path.name:
            raise EternalError("backup manifest does not describe this file")
        if sha256_file(path) != manifest.get("sha256"):
            raise EternalError("backup checksum mismatch")
        actual = self._verify_backup_file(path)
        if actual["schemaVersions"] != manifest.get("schemaVersions"):
            raise EternalError("backup schema record mismatch")
        return manifest

    def restore(self, backup: Path, target_dir: Path) -> None:
        """Prepare an isolated restore directory. Never touches the live data directory."""
        with self._op_lock():
            data = self.state.load()
            current = data.get("current")
            self._admit("restore", current if isinstance(current, str) else None)
            if ops.path_inside(target_dir, self.data_dir) or ops.path_inside(self.data_dir, target_dir):
                raise EternalError("restore target must be isolated from the live data directory")
            if ops.path_inside(target_dir, self.backup_dir) or ops.path_inside(target_dir, REPO_ROOT):
                raise EternalError("restore target must not be inside the backup directory or Git tree")
            if target_dir.exists() and any(target_dir.iterdir()):
                raise EternalError("restore target must be empty or absent (no destructive overwrite)")
            manifest = self.verify_backup(backup)
            if isinstance(current, str) and current in data["artifacts"]:
                artifact_schema = set(data["artifacts"][current]["schemaVersions"])
                backup_schema = set(manifest["schemaVersions"])
                if not backup_schema <= artifact_schema:
                    raise EternalError("backup schema is newer than the current artifact; restore together with the matching artifact")
            target_dir.mkdir(parents=True, exist_ok=True)
            checks = Checks()
            check_local_fs(checks, target_dir, "restore target", mountinfo=self.host.mountinfo)
            checks.raise_if_failed()
            tmp = target_dir / f".{DB_NAME}.restore"
            _copy_fsync(backup, tmp)
            os.replace(tmp, target_dir / DB_NAME)
            os.chmod(target_dir / DB_NAME, 0o600)
            os.chmod(target_dir, 0o700)
            self.host.chown(target_dir / DB_NAME, self.host.runtime_uid, self.host.runtime_gid)
            self.host.chown(target_dir, self.host.runtime_uid, self.host.runtime_gid)
            self.state.record(data, "restore-prepared", backup=backup.name, target=str(target_dir))
            self.state.save(data)
            info("isolated restore prepared; run 'restore-check' and switch CHRONOS_DATA_DIR only by explicit Owner action")

    def restore_acceptance_preflight(
        self,
        target_dir: Path,
        image_id: str,
        backup: Path | None = None,
    ) -> dict[str, Any]:
        """Validate an isolated restore target while the caller holds the service lock."""
        if not is_image_id(image_id):
            raise EternalError("no artifact selected; pass --image <sha256:...> from a recorded build")
        data = self.state.load()
        artifact = self._artifact(data, image_id)
        if ops.path_inside(target_dir, self.data_dir) or ops.path_inside(self.data_dir, target_dir):
            raise EternalError("restore-check must not use the live data directory")
        if ops.path_inside(target_dir, self.backup_dir) or ops.path_inside(self.backup_dir, target_dir):
            raise EternalError("restore target must be isolated from the backup directory")
        if ops.path_inside(target_dir, self.cred_dir) or ops.path_inside(self.cred_dir, target_dir):
            raise EternalError("restore target must be isolated from the credentials directory")
        if ops.path_inside(target_dir, REPO_ROOT) or ops.path_inside(REPO_ROOT, target_dir):
            raise EternalError("restore target must be isolated from the Git tree")
        checks = Checks()
        check_owner_mode(
            checks,
            target_dir,
            "restore target",
            uid=self.host.runtime_uid,
            gid=self.host.runtime_gid,
            mode=0o700,
        )
        self.check_registry(checks)
        checks.raise_if_failed()
        if backup is not None:
            if not ops.path_inside(backup, self.backup_dir):
                raise EternalError("backup is outside the configured backup directory")
            self.verify_backup(backup)
        db = target_dir / DB_NAME
        if not db.is_file() or db.is_symlink():
            raise EternalError("restore-check target has no regular database file")
        restored_schema = set(read_schema_versions(db))
        if not restored_schema <= set(artifact["schemaVersions"]):
            raise EternalError("restored data schema is newer than the selected artifact")
        return artifact

    def restore_check(self, target_dir: Path, image_id: str | None = None) -> None:
        """Start an admitted artifact on restored data without network and wait for health."""
        with self._op_lock():
            data = self.state.load()
            selected = image_id or data.get("current")
            if not isinstance(selected, str) or not is_image_id(selected):
                raise EternalError("no artifact selected; pass --image <sha256:...> from a recorded build")
            self._admit("restore", selected)
            self.restore_acceptance_preflight(target_dir, selected)
            name = "eternal-chronos-restore-check"
            runner = self.host.runner
            ready_timeout = float(self.cfg["CHRONOS_READY_TIMEOUT_SECONDS"])
            deadline = self.host.clock() + ready_timeout
            runner.run(
                [
                    "docker",
                    "run",
                    "-d",
                    "--rm",
                    "--name",
                    name,
                    "--network",
                    "none",
                    "--read-only",
                    "--tmpfs",
                    "/tmp:rw,nosuid,nodev,size=1g",
                    "--user",
                    f"{self.host.runtime_uid}:{self.host.runtime_gid}",
                    "--cap-drop",
                    "ALL",
                    "--security-opt",
                    "no-new-privileges:true",
                    "--pull",
                    "never",
                    "-e",
                    "REMOTE_ALLOWED_HOSTS=127.0.0.1:*",
                    "--mount",
                    f"type=bind,source={target_dir},target=/data",
                    "--mount",
                    f"type=bind,source={self.cred_dir},target=/run/chronos/credentials,readonly",
                    selected,
                ]
            )
            stop_error: str | None = None
            readiness_error: Exception | None = None
            try:
                def healthy() -> bool:
                    remaining = deadline - self.host.clock()
                    if remaining <= 0:
                        return False
                    result = runner.run(
                        ["docker", "inspect", "--format", "{{.State.Health.Status}}", name],
                        check=False,
                        timeout=remaining,
                    )
                    return result.stdout.strip() == "healthy"

                healthy = ops.wait_until(
                    healthy,
                    timeout=ready_timeout,
                    sleep=self.host.sleep,
                    clock=self.host.clock,
                )
            except Exception as exc:
                readiness_error = exc
            finally:
                try:
                    stopped = runner.run(["docker", "stop", "--timeout", "60", name], check=False, timeout=65)
                    if stopped.returncode != 0:
                        stop_error = "docker stop exited unsuccessfully"
                except EternalError as exc:
                    stop_error = str(exc)
            if readiness_error is not None:
                if stop_error:
                    raise EternalError(f"{readiness_error}; cleanup failed: {stop_error}") from readiness_error
                raise readiness_error
            if not healthy:
                message = "restored data did not become ready in the isolated check"
                if stop_error:
                    message += f"; cleanup failed: {stop_error}"
                raise EternalError(message)
            if stop_error:
                raise EternalError(f"restored data became ready, but cleanup failed: {stop_error}")
            info("isolated restore check: ready (verify a synthetic memory via memory_search before switching)")

    # ---- upgrade / rollback --------------------------------------------

    def upgrade(self, image_id: str) -> None:
        with self._op_lock():
            data = self.state.load()
            self._artifact(data, image_id)
            self._admit("upgrade", image_id)
            current = data.get("current")
            if current == image_id:
                raise EternalError("image is already current")
            self._validate_start_locked(data, image_id)
            db = self.data_dir / DB_NAME
            backup = self._backup_locked("pre-upgrade") if db.exists() else None
            data = self.state.load()
            data["preUpgradeBackup"] = backup.name if backup else None
            self.state.record(
                data,
                "upgrade-attempt",
                fromImage=current,
                toImage=image_id,
                backup=backup.name if backup else None,
            )
            self.state.save(data)
            self.compose(self._current_tag(data), "down", "--timeout", "60")
            self.state.record(data, "upgrade", fromImage=current, toImage=image_id)
            self._start_locked(data, image_id)

    def rollback(self) -> None:
        with self._op_lock():
            data = self.state.load()
            previous, current = data.get("previous"), data.get("current")
            if not isinstance(previous, str) or not isinstance(current, str):
                raise EternalError("no previous artifact recorded")
            prev_artifact = self._artifact(data, previous)
            self._admit("rollback", previous)
            self._validate_start_locked(data, previous)
            db = self.data_dir / DB_NAME
            if db.exists():
                snapshot = self._backup_locked("pre-rollback")
                db_schema = set(read_schema_versions(snapshot))
                if db_schema != set(prev_artifact["schemaVersions"]):
                    raise EternalError(
                        "stored schema differs from the previous artifact (forward-only migrations); "
                        f"restore the pre-upgrade backup ({data.get('preUpgradeBackup')}) with the previous "
                        "artifact via 'restore' instead"
                    )
            data = self.state.load()
            self.compose(self._current_tag(data), "down", "--timeout", "60")
            self.state.record(data, "rollback", fromImage=current, toImage=previous)
            data["current"], data["previous"] = previous, current
            self._start_locked(data, previous)


def _is_guard_rule(line: str, chain: str, bridge: str) -> bool:
    tokens = line.split()
    if tokens[:2] != ["-A", chain] or "-j" not in tokens or tokens[tokens.index("-j") + 1] != "DROP":
        return False
    if "-i" not in tokens or tokens[tokens.index("-i") + 1] != bridge:
        return False
    if "--ctstate" not in tokens:
        return False
    idx = tokens.index("--ctstate")
    states = set(tokens[idx + 1].split(","))
    return tokens[idx - 1] == "!" and states == {"RELATED", "ESTABLISHED"}


def _guard_rule_spec(chain: str, bridge: str) -> list[str]:
    return [
        "-A",
        chain,
        "-i",
        bridge,
        "-m",
        "conntrack",
        "!",
        "--ctstate",
        "RELATED,ESTABLISHED",
        "-j",
        "DROP",
    ]


def _copy_fsync(src: Path, dest: Path) -> None:
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    created = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as out, src.open("rb") as inp:
            shutil.copyfileobj(inp, out, 1024 * 1024)
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        try:
            current = dest.lstat()
            if (current.st_dev, current.st_ino) == (created.st_dev, created.st_ino):
                dest.unlink()
        except OSError:
            pass
        raise


def _sqlite_backup(src: Path, dest: Path) -> None:
    """Offline consistent copy with the SQLite backup API (service stopped)."""
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    try:
        source = sqlite3.connect(f"{src.resolve().as_uri()}?mode=ro", uri=True)
        try:
            target = sqlite3.connect(dest)
            try:
                source.backup(target)
            finally:
                target.close()
        finally:
            source.close()
    except sqlite3.Error:
        dest.unlink(missing_ok=True)
        raise EternalError("offline backup failed") from None


def read_schema_versions(db_file: Path) -> list[str]:
    """Return applied migration versions from a backup copy (opened immutable, read-only)."""
    try:
        conn = sqlite3.connect(f"{db_file.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    except sqlite3.Error:
        raise EternalError("backup file cannot be opened") from None
    try:
        integrity = conn.execute("PRAGMA integrity_check").fetchone()
        if not integrity or integrity[0] != "ok":
            raise EternalError("backup integrity check failed")
        rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
    except sqlite3.Error:
        raise EternalError("backup has no readable schema_migrations table") from None
    finally:
        conn.close()
    return sorted(str(r[0]) for r in rows)
