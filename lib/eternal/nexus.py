"""Nexus Managed Remote deployment (upstream v3.0.0 Eternal Integration Contract v1).

Upstream owns serve-remote startup validation, the committed-content
boundary, authentication/authorization, redaction and fail-closed behaviour.
This module owns: pinned release build/installation, the dedicated clone and
witness directory, commit-bound storage selection, external configuration,
token-file operations, the hardened systemd unit and lifecycle operations.
"""

from __future__ import annotations

import grp
import hashlib
import json
import os
import pwd
import re
import shutil
import stat
import ssl
import time
import tarfile
import tempfile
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
    PreflightError,
    Runner,
    atomic_write,
    check_free_space,
    check_local_fs,
    check_owner_mode,
    ensure_dir,
    free_bytes,
    info,
    is_full_sha1,
    is_sha256_hex,
    load_json,
    operation_lock,
    parse_env_file,
)
from .policy import POLICY_PATH, AdmissionContext, require_admission

SERVICE = "nexus"
SERVICE_TRAVERSAL_DIR_MODE = 0o750
SERVICE_READONLY_FILE_MODE = 0o440
DEPLOY_DIR = REPO_ROOT / "deployments" / SERVICE
LOCK_FILE = DEPLOY_DIR / "artifact.lock.json"
UNIT_TEMPLATE = DEPLOY_DIR / "eternal-nexus.service.in"
BUILD_DOCKERFILE = DEPLOY_DIR / "build" / "Dockerfile"
UNIT_NAME = "eternal-nexus.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME
TLS_PROXY_USER = "eternal-nexus-proxy"
TLS_PROXY_UNIT_NAME = "eternal-nexus-ollama-tls.service"
TLS_PROXY_UNIT_PATH = Path("/etc/systemd/system") / TLS_PROXY_UNIT_NAME
TLS_PROXY_TEMPLATE = DEPLOY_DIR / "eternal-nexus-ollama-tls.service.in"
TLS_PROXY_PORT = 11435
OLLAMA_BACKEND_PORT = 11434
JOURNALD_CONF = Path("/etc/systemd/journald@eternal-nexus.conf")
REMOTE_TOOLS = frozenset(
    {
        "semantic_search",
        "grep_search",
        "hybrid_search",
        "get_context",
        "get_file_outline",
        "get_symbol_source",
        "get_symbol_context",
        "index_status",
    }
)
FORBIDDEN_GIT_KEYS = (
    "include.",
    "includeif.",
    "filter.",
    "core.fsmonitor",
    "core.hookspath",
    "url.",
)
WORKSPACE_ID = r"[a-z0-9][a-z0-9-]{0,62}"
_ABS = r"/[^\s,]*"
_TOKEN_FIELDS = {"id", "sha256", "workspaces"}
_TOKEN_OPTIONAL = {"tools", "notAfter"}

CONFIG_SCHEMA: dict[str, KeySpec] = {
    "ETERNAL_SERVICE_ID": KeySpec(pattern=SERVICE),
    "ETERNAL_ENVIRONMENT_ID": KeySpec(pattern=r"[a-z0-9][a-z0-9-]{0,62}"),
    "ETERNAL_HOST_ID": KeySpec(pattern=r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}"),
    "ETERNAL_ADMISSION_FILE": KeySpec(pattern=_ABS),
    "NX_BASE_DIR": KeySpec(pattern=_ABS),
    "NX_SERVICE_USER": KeySpec(pattern=r"[a-z_][a-z0-9_-]{0,31}"),
    "NX_CLONE_OWNER": KeySpec(required=False, default="root", pattern=r"[a-z_][a-z0-9_-]{0,31}"),
    "NX_WORKSPACE_ID": KeySpec(pattern=WORKSPACE_ID),
    "NX_REPOSITORY_URL": KeySpec(pattern=r"https://[^\s]+"),
    "NX_APPROVED_COMMIT": KeySpec(pattern=r"[0-9a-f]{40}"),
    "NX_RELEASE": KeySpec(pattern=r"[0-9a-f]{40}"),
    "NX_LISTEN_PORT": KeySpec(required=False, default="9300", pattern=r"[0-9]{4,5}"),
    "NX_EXTERNAL_HOST": KeySpec(pattern=r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?"),
    "NX_OLLAMA_URL": KeySpec(
        required=False, default="https://127.0.0.1:11435", pattern=r"https://127\.0\.0\.1:11435"
    ),
    "NX_EMBED_MODEL": KeySpec(required=False, default="nomic-embed-text", pattern=r"[A-Za-z0-9._:/-]+"),
    "NX_EMBED_DIMENSIONS": KeySpec(required=False, default="768", pattern=r"[0-9]{2,5}"),
    "NX_MAX_TOP_K": KeySpec(required=False, default="20", pattern=r"[0-9]{1,2}"),
    "NX_MAX_RESULTS": KeySpec(required=False, default="100", pattern=r"[0-9]{1,3}"),
    "NX_FORBIDDEN_PROBES": KeySpec(required=False, default="/etc/shadow,/root", pattern=rf"{_ABS}(,{_ABS})*"),
    "NX_MEMORY_MAX": KeySpec(required=False, default="8G", pattern=r"[0-9]+[MG]"),
    "NX_CPU_QUOTA": KeySpec(required=False, default="400%", pattern=r"[0-9]{2,4}%"),
    "NX_TASKS_MAX": KeySpec(required=False, default="512", pattern=r"[0-9]{2,5}"),
    "NX_JOURNAL_MAX_USE": KeySpec(required=False, default="200M", pattern=r"[0-9]+[MG]"),
    "NX_JOURNAL_RETENTION": KeySpec(required=False, default="14day", pattern=r"[0-9]+(day|week|month)"),
    "NX_MIN_FREE_GIB": KeySpec(required=False, default="10", pattern=r"[0-9]+"),
    "NX_READY_TIMEOUT_SECONDS": KeySpec(required=False, default="1800", pattern=r"[0-9]{2,5}"),
}


@dataclass
class Host:
    runner: Runner = field(default_factory=Runner)
    mountinfo: Path = Path("/proc/self/mountinfo")
    free_fn: Callable[[Path], int] = free_bytes
    hostname: str | None = None
    policy_path: Path = POLICY_PATH
    euid: Callable[[], int] = os.geteuid
    getpwnam: Callable[[str], Any] = pwd.getpwnam
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic
    probe: Callable[..., ops.Probe] = ops.http_probe
    tls_probe: Callable[..., ops.Probe] = ops.https_probe
    unit_path: Path = UNIT_PATH
    tls_unit_path: Path = TLS_PROXY_UNIT_PATH
    journald_conf: Path = JOURNALD_CONF
    root_uid: int = 0  # injectable only for fixture tests


# --------------------------------------------------------------------------
# Token file (upstream docs/remote/token-file.example.json)
# --------------------------------------------------------------------------


def validate_token_doc(doc: Any, workspace_id: str) -> list[str]:
    errors: list[str] = []
    if not isinstance(doc, dict) or doc.get("schemaVersion") != 1 or set(doc) != {"schemaVersion", "tokens"}:
        return ["token file must be {schemaVersion: 1, tokens: [...]}"]
    tokens = doc["tokens"]
    if not isinstance(tokens, list):
        return ["tokens must be a list"]
    ids: set[str] = set()
    hashes: set[str] = set()
    for index, tok in enumerate(tokens):
        label = f"token #{index}"
        if not isinstance(tok, dict) or not _TOKEN_FIELDS <= set(tok) or not set(tok) <= _TOKEN_FIELDS | _TOKEN_OPTIONAL:
            errors.append(f"{label} has missing or unknown fields")
            continue
        if not isinstance(tok["id"], str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", tok["id"]):
            errors.append(f"{label} id invalid")
        if not isinstance(tok["sha256"], str) or not is_sha256_hex(tok["sha256"]):
            errors.append(f"{label} sha256 must be 64 lowercase hex characters")
        elif re.fullmatch(r"(.)\1{63}", tok["sha256"]):
            errors.append(f"{label} sha256 is a dummy example value")
        if tok["workspaces"] != [workspace_id]:
            errors.append(f"{label} must be scoped to exactly the deployed workspace")
        if "tools" in tok:
            tools = tok["tools"]
            if not (
                isinstance(tools, list)
                and tools
                and all(isinstance(tool, str) for tool in tools)
                and set(tools) <= REMOTE_TOOLS
            ):
                errors.append(f"{label} tools must be a non-empty subset of the read-only allowlist")
        if "notAfter" in tok:
            try:
                parsed = datetime.fromisoformat(str(tok["notAfter"]).replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    raise ValueError
            except ValueError:
                errors.append(f"{label} notAfter must be ISO 8601 with a timezone")
        token_id, token_hash = tok.get("id"), tok.get("sha256")
        if isinstance(token_id, str):
            if token_id in ids:
                errors.append(f"{label} duplicates an id or hash")
            ids.add(token_id)
        if isinstance(token_hash, str):
            if token_hash in hashes:
                errors.append(f"{label} duplicates an id or hash")
            hashes.add(token_hash)
    return errors


def tree_digest(root: Path) -> str:
    """Deterministic digest over relative paths, modes, symlink targets and file contents."""
    digest = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames + [d for d in dirnames if (Path(dirpath) / d).is_symlink()]):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if rel == "ETERNAL_TREE.sha256":
                continue
            st = os.lstat(path)
            digest.update(rel.encode() + b"\0" + oct(stat.S_IMODE(st.st_mode)).encode() + b"\0")
            if stat.S_ISLNK(st.st_mode):
                digest.update(b"L" + os.readlink(path).encode())
            else:
                with path.open("rb") as handle:
                    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                        digest.update(chunk)
            digest.update(b"\0")
    return digest.hexdigest()


class NexusDeployment:
    def __init__(self, config_path: Path, host: Host | None = None) -> None:
        self.config_path = config_path
        self.cfg = parse_env_file(config_path, CONFIG_SCHEMA)
        self.host = host or Host()
        self.lock = load_json(LOCK_FILE, "artifact lock")
        self.base = Path(self.cfg["NX_BASE_DIR"])
        self.clone = self.base / "clone"
        self.witness = self.clone / ".nexus"
        self.config_dir = self.base / "config"
        self.remote_config = self.config_dir / "remote-config.json"
        self.runtime_config = self.config_dir / "nexus-runtime.json"
        self.ollama_ca = self.config_dir / "ollama-ca.pem"
        self.proxy_dir = self.base / "proxy"
        self.proxy_bundle = self.proxy_dir / "ollama-server.pem"
        self.proxy_config = self.proxy_dir / "ollama-stunnel.conf"
        self.secrets_dir = self.base / "secrets"
        self.token_file = self.secrets_dir / "tokens.json"
        self.releases = self.base / "releases"
        self.storage_parent = self.base / "storage"
        self.backup_dir = self.base / "backups"
        self.state_dir = self.base / "state"
        self.state = ops.StateFile(self.state_dir / "state.json")
        self.port = int(self.cfg["NX_LISTEN_PORT"])
        self._validate()

    def _validate(self) -> None:
        errors: list[str] = []
        if not 1024 <= self.port <= 65535:
            errors.append("NX_LISTEN_PORT must be 1024-65535")
        if ops.path_inside(self.base, REPO_ROOT):
            errors.append("NX_BASE_DIR must be outside the Git working tree")
        if ops.path_inside(self.base, Path("/etc/eternal")):
            errors.append("NX_BASE_DIR must not be inside systemd-hidden /etc/eternal")
        if self.cfg["NX_SERVICE_USER"] == self.cfg["NX_CLONE_OWNER"]:
            errors.append("NX_CLONE_OWNER must differ from NX_SERVICE_USER")
        if not 1 <= int(self.cfg["NX_MAX_TOP_K"]) <= 50 or not 1 <= int(self.cfg["NX_MAX_RESULTS"]) <= 200:
            errors.append("limits may only lower the upstream defaults (maxTopK<=50, maxResults<=200)")
        if errors:
            raise EternalError("invalid configuration: " + "; ".join(errors))

    # ---- identities ----------------------------------------------------

    def service_account(self) -> Any:
        try:
            return self.host.getpwnam(self.cfg["NX_SERVICE_USER"])
        except KeyError:
            raise EternalError("service user does not exist (create a dedicated system user first)") from None

    def proxy_account(self) -> Any:
        try:
            return self.host.getpwnam(TLS_PROXY_USER)
        except KeyError:
            raise EternalError("dedicated Ollama TLS proxy user does not exist") from None

    def clone_owner(self) -> Any:
        try:
            return self.host.getpwnam(self.cfg["NX_CLONE_OWNER"])
        except KeyError:
            raise EternalError("clone owner user does not exist") from None

    def storage_dir(self, release: str | None = None, commit: str | None = None) -> Path:
        release = release or self.cfg["NX_RELEASE"]
        commit = commit or self.cfg["NX_APPROVED_COMMIT"]
        return self.storage_parent / f"{self.cfg['NX_WORKSPACE_ID']}-{release[:12]}-{commit[:12]}"

    def release_dir(self, release: str | None = None) -> Path:
        return self.releases / (release or self.cfg["NX_RELEASE"])

    def _admit(
        self,
        action: str,
        *,
        release: str | None = None,
        commit: str | None = None,
        network_required: bool = False,
    ) -> None:
        require_admission(
            Path(self.cfg["ETERNAL_ADMISSION_FILE"]),
            AdmissionContext(
                service=SERVICE,
                environment=self.cfg["ETERNAL_ENVIRONMENT_ID"],
                host_id=self.cfg["ETERNAL_HOST_ID"],
                action=action,
                release=release,
                workspace_commit=commit,
                forbidden_providers=frozenset({"cloudflare.tunnel", "cloudflare.workers_paid", "cloudflare.containers"}),
                network_required=network_required,
                network_repository=self.cfg["NX_REPOSITORY_URL"] if network_required else None,
            ),
            policy_path=self.host.policy_path,
            hostname=self.host.hostname,
        )

    def _require_root(self, action: str) -> None:
        if self.host.euid() != 0:
            raise EternalError(f"{action} must run as root on the target host")

    def _op_lock(self) -> Any:
        return operation_lock(self.state_dir / ".eternalctl.lock")

    # ---- rendering -----------------------------------------------------

    def render_remote_config(self, storage: Path | None = None) -> dict[str, Any]:
        probes = [p for p in self.cfg["NX_FORBIDDEN_PROBES"].split(",") if p]
        return {
            "schemaVersion": 1,
            "workspace": {
                "id": self.cfg["NX_WORKSPACE_ID"],
                "root": str(self.clone),
                "approvedCommit": self.cfg["NX_APPROVED_COMMIT"],
                "contentScope": "committed",
            },
            "runtimeConfigPath": str(self.runtime_config),
            "storageRoot": str(storage or self.storage_dir()),
            "listen": {"port": self.port},
            "externalHost": self.cfg["NX_EXTERNAL_HOST"],
            "allowedOrigins": [],
            "tokenFile": str(self.token_file),
            "limits": {"maxTopK": int(self.cfg["NX_MAX_TOP_K"]), "maxResults": int(self.cfg["NX_MAX_RESULTS"])},
            "forbiddenPathProbes": probes,
        }

    def render_runtime_config(self) -> dict[str, Any]:
        return {
            "embedding": {
                "provider": "ollama",
                "model": self.cfg["NX_EMBED_MODEL"],
                "dimensions": int(self.cfg["NX_EMBED_DIMENSIONS"]),
                "baseUrl": self.cfg["NX_OLLAMA_URL"],
                "maxConcurrency": 1,
            }
        }

    def render_unit(self, release: str | None = None, storage: Path | None = None) -> str:
        account = self.service_account()
        try:
            group = grp.getgrgid(account.pw_gid).gr_name
        except KeyError:
            raise EternalError("service user primary group does not exist") from None
        values = {
            "WORKSPACE_ID": self.cfg["NX_WORKSPACE_ID"],
            "SERVICE_USER": account.pw_name,
            "SERVICE_GROUP": group,
            "SERVICE_HOME": account.pw_dir,
            "RELEASE_DIR": str(self.release_dir(release)),
            "REMOTE_CONFIG": str(self.remote_config),
            "OLLAMA_CA_FILE": str(self.ollama_ca),
            "STORAGE_DIR": str(storage or self.storage_dir()),
            "WITNESS_DIR": str(self.witness),
            "MEMORY_MAX": self.cfg["NX_MEMORY_MAX"],
            "CPU_QUOTA": self.cfg["NX_CPU_QUOTA"],
            "TASKS_MAX": self.cfg["NX_TASKS_MAX"],
        }
        text = UNIT_TEMPLATE.read_text(encoding="utf-8")
        for key, value in values.items():
            if re.search(r"\s", value):
                raise EternalError(f"unit value {key} must not contain whitespace")
            text = text.replace(f"@{key}@", value)
        if re.search(r"@[A-Z_]+@", text):
            raise EternalError("unit template has unrendered placeholders")
        if re.search(r"^Environment=NEXUS_", text, re.M):
            raise EternalError("unit must not define NEXUS_* variables")
        return text

    def render_ollama_tls_config(self) -> str:
        return (
            "# Rendered by eternalctl. Fixed loopback-only TLS wrapper for Ollama.\n"
            "foreground = yes\n"
            "debug = notice\n"
            "[ollama]\n"
            f"accept = 127.0.0.1:{TLS_PROXY_PORT}\n"
            f"connect = 127.0.0.1:{OLLAMA_BACKEND_PORT}\n"
            f"cert = {self.proxy_bundle}\n"
            "sslVersionMin = TLSv1.2\n"
        )

    def render_ollama_tls_unit(self) -> str:
        account = self.proxy_account()
        try:
            group = grp.getgrgid(account.pw_gid).gr_name
        except KeyError:
            raise EternalError("Ollama TLS proxy primary group does not exist") from None
        binary = self.host.runner.which("stunnel")
        if binary is None:
            raise EternalError("stunnel is required for the local Ollama TLS proxy")
        values = {
            "PROXY_USER": account.pw_name,
            "PROXY_GROUP": group,
            "STUNNEL_BINARY": binary,
            "STUNNEL_CONFIG": str(self.proxy_config),
        }
        text = TLS_PROXY_TEMPLATE.read_text(encoding="utf-8")
        for key, value in values.items():
            if re.search(r"\s", value):
                raise EternalError(f"TLS proxy unit value {key} must not contain whitespace")
            text = text.replace(f"@{key}@", value)
        if re.search(r"@[A-Z_]+@", text):
            raise EternalError("TLS proxy unit template has unrendered placeholders")
        return text

    def render_journald(self) -> str:
        return (
            "# Rendered by eternalctl: bounded private log namespace for eternal-nexus.\n"
            "[Journal]\n"
            "Storage=persistent\n"
            f"SystemMaxUse={self.cfg['NX_JOURNAL_MAX_USE']}\n"
            f"MaxRetentionSec={self.cfg['NX_JOURNAL_RETENTION']}\n"
            "ForwardToSyslog=no\n"
            "ForwardToWall=no\n"
        )

    # ---- preflight -----------------------------------------------------

    def preflight(
        self, *, release: str | None = None, storage: Path | None = None, check_ollama: bool = True
    ) -> Checks:
        checks = Checks()
        runner = self.host.runner
        release = release or self.cfg["NX_RELEASE"]
        storage = storage or self.storage_dir(release)
        if self.host.euid() != 0:
            checks.fail("preflight must run as root (it verifies permissions as the service user)")
            return checks
        if ops.path_inside(self.config_path, REPO_ROOT):
            checks.fail("host configuration must live outside the Git working tree")
        checks.require(
            self.cfg["ETERNAL_HOST_ID"] == (self.host.hostname or __import__("socket").gethostname()),
            "host identity matches",
            "ETERNAL_HOST_ID does not match this host",
        )
        try:
            account = self.service_account()
            owner = self.clone_owner()
        except EternalError as exc:
            checks.fail(str(exc))
            return checks
        uid, gid = account.pw_uid, account.pw_gid
        checks.require(uid != 0, "service UID is non-root", "service user must not be UID 0")
        checks.require(uid != owner.pw_uid, "clone owner differs from service UID", "clone must not be owned by the service UID")
        home = Path(account.pw_dir)
        checks.require(
            not (ops.path_inside(home, Path("/home")) or ops.path_inside(home, Path("/root"))),
            "service HOME outside /home and /root",
            "service HOME must not be under /home or /root (ProtectHome)",
        )
        check_owner_mode(checks, home, "service HOME", uid=uid, mode=0o700)
        check_local_fs(checks, home, "service HOME", mountinfo=self.host.mountinfo)
        check_owner_mode(checks, self.base, "base directory", uid=self.host.root_uid, forbid_bits=0o022)
        check_owner_mode(checks, self.state_dir, "state directory", uid=self.host.root_uid, mode=0o700)
        check_owner_mode(checks, self.backup_dir, "backup directory", uid=self.host.root_uid, mode=0o700)

        # Release artifact: root-owned, read-only, integrity digest matches.
        rel = self.release_dir(release)
        if check_owner_mode(checks, rel, "release directory", uid=self.host.root_uid, forbid_bits=0o022) is not None:
            recorded = (rel / "ETERNAL_TREE.sha256").read_text().strip() if (rel / "ETERNAL_TREE.sha256").exists() else ""
            checks.require(
                bool(recorded) and recorded == tree_digest(rel),
                "release tree digest matches the installed record",
                "release tree digest mismatch or missing (artifact modified?)",
            )
            buildinfo = rel / "ETERNAL_BUILDINFO.json"
            try:
                info_doc = json.loads(buildinfo.read_text())
                commit = info_doc.get("commit") if isinstance(info_doc, dict) else None
            except (OSError, json.JSONDecodeError):
                commit = None
            checks.require(commit == release, "release build commit matches", "release build commit does not match NX_RELEASE")
            checks.require((rel / "node" / "bin" / "node").is_file(), "pinned node present", "pinned node binary missing")

        # Clone: operator-owned, read-only to the service, approved commit, clean, hardened config.
        self._check_clone(checks, uid, owner.pw_uid)

        # Configuration and token file.
        check_owner_mode(checks, self.config_dir, "config directory", uid=self.host.root_uid, gid=gid, mode=0o750)
        check_owner_mode(checks, self.secrets_dir, "secrets directory", uid=self.host.root_uid, gid=gid, mode=0o750)
        self._check_ollama_tls(checks)
        tst = check_owner_mode(checks, self.token_file, "token file", uid=uid, mode=0o600, kind="file")
        if tst is not None:
            try:
                doc = json.loads(self.token_file.read_text())
            except (OSError, json.JSONDecodeError):
                doc = None
            errors = validate_token_doc(doc, self.cfg["NX_WORKSPACE_ID"])
            if errors:
                checks.fail("token file invalid: " + "; ".join(errors))
            elif not doc["tokens"]:
                checks.fail("token file has no tokens")

        # Storage: commit-bound, private, local filesystem, capacity.
        check_owner_mode(checks, self.storage_parent, "storage parent", uid=self.host.root_uid, forbid_bits=0o022)
        if storage.exists():
            check_owner_mode(checks, storage, "storage directory", uid=uid, mode=0o700)
            marker = storage / "remote-binding.json"
            if marker.exists():
                try:
                    bound = json.loads(marker.read_text())
                except (OSError, json.JSONDecodeError):
                    bound = {}
                checks.require(
                    isinstance(bound, dict)
                    and bound.get("workspaceId") == self.cfg["NX_WORKSPACE_ID"]
                    and bound.get("approvedCommit") == self.cfg["NX_APPROVED_COMMIT"],
                    "storage binding matches workspace and approved commit",
                    "storage is bound to another workspace/commit (use a fresh storage root)",
                )
            elif any(storage.iterdir()):
                checks.fail("storage directory is not empty and has no binding marker")
        effective_storage = storage if storage.exists() else self.storage_parent
        check_local_fs(checks, effective_storage, "storage", mountinfo=self.host.mountinfo)
        check_free_space(checks, effective_storage, "storage", float(self.cfg["NX_MIN_FREE_GIB"]), self.host.free_fn)

        # Git executable: /usr/bin/git in a directory the service cannot write.
        checks.require(Path("/usr/bin/git").is_file(), "/usr/bin/git present", "/usr/bin/git missing")
        user = account.pw_name
        if runner.which("runuser") is None:
            checks.fail("runuser not found; service-user permissions cannot be verified")
            if check_ollama:
                self._check_ollama(checks)
            return checks
        for path, should_write in ((Path("/usr/bin"), False), (self.clone, False), (self.witness, True), (home, True)):
            res = runner.run(["runuser", "-u", user, "--", "test", "-w", str(path)], check=False)
            writable = res.returncode == 0
            checks.require(
                writable == should_write,
                f"{path} {'writable' if should_write else 'not writable'} by service user",
                f"{path} must {'be' if should_write else 'not be'} writable by the service user",
            )
        for probe in [p for p in self.cfg["NX_FORBIDDEN_PROBES"].split(",") if p]:
            res = runner.run(["runuser", "-u", user, "--", "test", "-r", probe], check=False)
            checks.require(res.returncode != 0, f"{probe} unreadable by service", f"{probe} is readable by the service user")

        # Local Ollama with the configured model, loopback only.
        if check_ollama:
            self._check_ollama(checks)
        checks.require(runner.which("systemctl") is not None, "systemctl present", "systemctl not found (systemd required)")
        return checks

    def _check_ollama_tls(self, checks: Checks) -> None:
        runner = self.host.runner
        binary = runner.which("stunnel")
        checks.require(binary is not None, "stunnel present", "stunnel not found (local Ollama TLS proxy required)")
        try:
            proxy = self.proxy_account()
        except EternalError as exc:
            checks.fail(str(exc))
            return
        service = self.service_account()
        checks.require(
            proxy.pw_uid not in (0, service.pw_uid),
            "Ollama TLS proxy user is dedicated and non-root",
            "Ollama TLS proxy user must be non-root and distinct from the Nexus service user",
        )
        check_owner_mode(
            checks, self.proxy_dir, "Ollama TLS proxy directory", uid=self.host.root_uid, gid=proxy.pw_gid, mode=0o750
        )
        check_owner_mode(
            checks,
            self.ollama_ca,
            "Ollama CA certificate",
            uid=self.host.root_uid,
            gid=service.pw_gid,
            mode=0o440,
            kind="file",
        )
        check_owner_mode(
            checks,
            self.proxy_bundle,
            "Ollama proxy certificate bundle",
            uid=self.host.root_uid,
            gid=proxy.pw_gid,
            mode=0o640,
            kind="file",
        )
        try:
            ssl.create_default_context(cafile=str(self.ollama_ca))
        except (OSError, ssl.SSLError):
            checks.fail("Ollama CA certificate is missing or invalid")
        try:
            ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(certfile=str(self.proxy_bundle))
        except (OSError, ssl.SSLError):
            checks.fail("Ollama proxy certificate bundle is missing or invalid")

        if runner.which("runuser") is not None:
            ca_readable = runner.run(
                ["runuser", "-u", service.pw_name, "--", "test", "-r", str(self.ollama_ca)], check=False
            )
            checks.require(
                ca_readable.returncode == 0,
                "Ollama CA certificate readable by Nexus",
                "Ollama CA certificate is not readable by the Nexus service user",
            )
            key_readable = runner.run(
                ["runuser", "-u", service.pw_name, "--", "test", "-r", str(self.proxy_bundle)], check=False
            )
            checks.require(
                key_readable.returncode != 0,
                "Ollama proxy key unreadable by Nexus",
                "Ollama proxy certificate bundle is readable by the Nexus service user",
            )
            proxy_readable = runner.run(
                ["runuser", "-u", proxy.pw_name, "--", "test", "-r", str(self.proxy_bundle)], check=False
            )
            checks.require(
                proxy_readable.returncode == 0,
                "Ollama proxy key readable by proxy",
                "Ollama proxy certificate bundle is not readable by the proxy user",
            )

    def _git(self, *args: str, check: bool = True) -> Any:
        return self.host.runner.run(
            ["git", "-c", f"safe.directory={self.clone}", "-C", str(self.clone), *args],
            env=self._git_environment(),
            check=check,
        )

    @staticmethod
    def _git_environment() -> dict[str, str]:
        return {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}

    def _assert_repository_origin(self) -> None:
        expected = self.cfg["NX_REPOSITORY_URL"]
        raw_origin = self._git("config", "--local", "--get", "remote.origin.url", check=False)
        if raw_origin.returncode != 0 or raw_origin.stdout.strip() != expected:
            raise EternalError("Nexus clone origin does not match the configured repository")
        effective_origins = self._git("remote", "get-url", "--all", "origin", check=False)
        origins = [line.strip() for line in effective_origins.stdout.splitlines() if line.strip()]
        if effective_origins.returncode != 0 or origins != [expected]:
            raise EternalError("Nexus clone effective origin does not match the configured repository")

    def _check_clone(self, checks: Checks, service_uid: int, owner_uid: int) -> None:
        st = check_owner_mode(checks, self.clone, "clone", uid=owner_uid, forbid_bits=0o022)
        if st is None:
            return
        if not checks.require((self.clone / ".git").is_dir(), "clone has a .git directory", "clone must have a .git directory"):
            return
        if self.host.runner.which("git") is None:
            checks.fail("git not found; clone preconditions cannot be verified")
            return
        fmt = self._git("rev-parse", "--show-object-format", check=False).stdout.strip()
        checks.require(fmt == "sha1", "clone object format sha1", "clone object format must be sha1")
        head = self._git("rev-parse", "HEAD", check=False).stdout.strip()
        checks.require(head == self.cfg["NX_APPROVED_COMMIT"], "clone HEAD is the approved commit", "clone HEAD is not the approved commit")
        status = self._git("status", "--porcelain", "--untracked-files=all", check=False)
        checks.require(status.returncode == 0 and status.stdout.strip() == "", "clone status clean", "clone status is not clean")
        try:
            self._assert_repository_origin()
        except EternalError:
            checks.fail("clone origin or effective Git destination does not match the configured repository")
        keys = (
            self.host.runner.run(["git", "config", "--file", str(self.clone / ".git" / "config"), "--list", "--name-only"], check=False)
            .stdout.lower()
            .splitlines()
        )
        bad = [k for k in keys if any(k.startswith(prefix) for prefix in FORBIDDEN_GIT_KEYS)]
        checks.require(not bad, "clone local Git config has no forbidden keys", "clone local Git config has forbidden keys")
        exclude = self.clone / ".git" / "info" / "exclude"
        lines = exclude.read_text().splitlines() if exclude.exists() else []
        checks.require("/.nexus/" in lines or ".nexus/" in lines, ".nexus/ excluded in .git/info/exclude", ".nexus/ is not excluded")
        check_owner_mode(checks, self.witness, "witness directory", uid=service_uid, mode=0o700)
        # No tracked file or directory may be writable by group/other.
        for dirpath, dirnames, filenames in os.walk(self.clone):
            if Path(dirpath) == self.witness or ops.path_inside(Path(dirpath), self.witness):
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if Path(dirpath, d) != self.witness]
            for name in dirnames + filenames:
                path = Path(dirpath, name)
                lst = os.lstat(path)
                if lst.st_uid == service_uid or stat.S_IMODE(lst.st_mode) & 0o022:
                    checks.fail("clone contains a path writable by or owned by the service user")
                    return

    def _check_ollama(self, checks: Checks) -> None:
        url = self.cfg["NX_OLLAMA_URL"]
        port = int(url.rsplit(":", 1)[1])
        probe = self.host.tls_probe(port, "/api/tags", ca_file=self.config_dir / "ollama-ca.pem")
        if probe.error is not None:
            checks.fail(f"local Ollama /api/tags probe failed: {probe.error}")
            return
        if probe.status != 200:
            checks.fail("local Ollama is not reachable on the configured loopback URL")
            return
        model = self.cfg["NX_EMBED_MODEL"]
        try:
            payload = json.loads(probe.body)
        except json.JSONDecodeError:
            payload = None
        names: set[str] = set()
        if isinstance(payload, dict) and isinstance(payload.get("models"), list):
            names = {
                entry["name"]
                for entry in payload["models"]
                if isinstance(entry, dict) and isinstance(entry.get("name"), str)
            }
        accepted = {model, f"{model}:latest"} if ":" not in model else {model}
        checks.require(
            bool(names & accepted),
            "Ollama has the configured embedding model",
            "Ollama does not list the configured embedding model",
        )

    # ---- release build / install --------------------------------------

    def _recover_release_record(self, target: Path, release: str) -> str:
        if target.is_symlink() or not target.is_dir():
            raise EternalError("existing release target is not a real directory; refusing to overwrite")
        try:
            info_doc = json.loads((target / "ETERNAL_BUILDINFO.json").read_text())
            recorded_digest = (target / "ETERNAL_TREE.sha256").read_text().strip()
            digest = tree_digest(target)
        except (OSError, json.JSONDecodeError):
            raise EternalError("existing release artifact cannot be verified; refusing to overwrite") from None
        if not isinstance(info_doc, dict) or info_doc.get("commit") != release:
            raise EternalError("existing release build commit does not match the pinned commit")
        if not recorded_digest or recorded_digest != digest or not (target / "node" / "bin" / "node").is_file():
            raise EternalError("existing release tree digest mismatch or missing; refusing to repair its state record")
        data = self.state.load()
        artifacts = data.get("artifacts")
        if not isinstance(artifacts, dict):
            raise EternalError("state artifact records are invalid; refusing to repair release state")
        existing = artifacts.get(release)
        if existing is not None:
            if isinstance(existing, dict) and existing.get("treeDigest") == digest:
                raise EternalError("release already installed (releases are immutable; never overwritten)")
            raise EternalError("existing release state record does not match the verified artifact")
        artifacts[release] = {"treeDigest": digest, "node": info_doc.get("node"), "installedAt": ops.utc_iso()}
        self.state.record(data, "install-release-recovered", release=release)
        self.state.save(data)
        print(release)
        return release

    def install_release(self) -> str:
        self._require_root("install-release")
        release = self.lock["source"]["commit"]
        service_gid = self.service_account().pw_gid
        self._admit("build", release=release)
        with self._op_lock():
            checks = Checks()
            check_owner_mode(checks, self.base, "base directory", uid=self.host.root_uid, forbid_bits=0o022)
            check_free_space(checks, self.base, "base directory", float(self.cfg["NX_MIN_FREE_GIB"]), self.host.free_fn)
            checks.raise_if_failed()
            data = self.state.load()
            target = self.release_dir(release)
            if target.exists():
                return self._recover_release_record(target, release)
            ensure_dir(self.releases, mode=0o755, uid=0, gid=0)
            staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=self.releases))
            try:
                self.host.runner.run(
                    [
                        "docker",
                        "build",
                        "-f",
                        str(BUILD_DOCKERFILE),
                        "--build-arg",
                        f"NEXUS_COMMIT={release}",
                        "--build-arg",
                        f"NEXUS_REPOSITORY={self.lock['source']['repository']}",
                        "--target",
                        "export",
                        "--output",
                        f"type=local,dest={staging}",
                        str(BUILD_DOCKERFILE.parent),
                    ],
                    capture=False,
                )
                info_doc = json.loads((staging / "ETERNAL_BUILDINFO.json").read_text())
                if not isinstance(info_doc, dict):
                    raise EternalError("built release build metadata is not a JSON object")
                if info_doc.get("commit") != release:
                    raise EternalError("built release commit does not match the pinned commit")
                for dirpath, dirnames, filenames in os.walk(staging):
                    for name in dirnames + filenames:
                        path = Path(dirpath, name)
                        os.lchown(path, 0, 0)
                        if not path.is_symlink():
                            mode = stat.S_IMODE(os.lstat(path).st_mode)
                            os.chmod(path, mode & ~0o222 if path.is_file() else (mode | 0o755) & ~0o022)
                os.chown(staging, 0, service_gid)
                os.chmod(staging, SERVICE_TRAVERSAL_DIR_MODE)
                digest = tree_digest(staging)
                checksum = staging / "ETERNAL_TREE.sha256"
                checksum.write_text(digest + "\n")
                os.chown(checksum, 0, service_gid)
                os.chmod(checksum, SERVICE_READONLY_FILE_MODE)
                os.rename(staging, target)
            except BaseException:
                shutil.rmtree(staging, ignore_errors=True)
                raise
            data["artifacts"][release] = {"treeDigest": digest, "node": info_doc.get("node"), "installedAt": ops.utc_iso()}
            self.state.record(data, "install-release", release=release)
            self.state.save(data)
            print(release)
            return release

    # ---- clone preparation / commit update ----------------------------

    def prepare(self) -> None:
        """Create directories, the dedicated clone and the witness directory (idempotent, non-destructive)."""
        self._require_root("prepare")
        commit = self.cfg["NX_APPROVED_COMMIT"]
        self._admit("prepare", commit=commit, network_required=True)
        account = self.service_account()
        proxy = self.proxy_account()
        owner = self.clone_owner()
        with self._op_lock():
            self._assert_inactive_if_configured()
            ensure_dir(self.base, mode=0o755, uid=0, gid=0)
            ensure_dir(self.state_dir, mode=0o700, uid=0, gid=0)
            ensure_dir(self.backup_dir, mode=0o700, uid=0, gid=0)
            ensure_dir(self.storage_parent, mode=0o755, uid=0, gid=0)
            ensure_dir(self.config_dir, mode=0o750, uid=0, gid=account.pw_gid)
            ensure_dir(self.secrets_dir, mode=0o750, uid=0, gid=account.pw_gid)
            ensure_dir(self.proxy_dir, mode=0o750, uid=0, gid=proxy.pw_gid)
            if not self.clone.exists():
                self.host.runner.run(
                    ["git", "clone", "-q", "--no-checkout", self.cfg["NX_REPOSITORY_URL"], str(self.clone)],
                    env=self._git_environment(),
                )
                self._git("-c", "advice.detachedHead=false", "checkout", "-q", "--detach", commit)
            elif self._git("rev-parse", "HEAD").stdout.strip() != commit:
                raise EternalError("existing clone is at another commit; use 'update-commit'")
            self._assert_repository_origin()
            self._finalize_clone(account.pw_uid, owner.pw_uid, owner.pw_gid)
            self._write_configs(self.storage_dir())
            info("prepared; add token hashes with 'tokens add', then run 'preflight'")

    def _finalize_clone(self, service_uid: int, owner_uid: int, owner_gid: int) -> None:
        service_gid = self.service_account().pw_gid
        exclude = self.clone / ".git" / "info" / "exclude"
        exclude.parent.mkdir(parents=True, exist_ok=True)
        lines = exclude.read_text().splitlines() if exclude.exists() else []
        if "/.nexus/" not in lines:
            with exclude.open("a") as handle:
                handle.write("/.nexus/\n")
        for dirpath, dirnames, filenames in os.walk(self.clone):
            if Path(dirpath) == self.witness:
                dirnames[:] = []
                continue
            for name in dirnames + filenames:
                path = Path(dirpath, name)
                if path == self.witness:
                    continue
                os.lchown(path, owner_uid, owner_gid)
                if not path.is_symlink():
                    mode = stat.S_IMODE(os.lstat(path).st_mode)
                    os.chmod(path, mode & ~0o022)
        os.chown(self.clone, owner_uid, service_gid)
        os.chmod(self.clone, SERVICE_TRAVERSAL_DIR_MODE)
        if self.witness.is_symlink():
            raise EternalError("witness path must not be a symlink")
        self.witness.mkdir(mode=0o700, exist_ok=True)
        os.chown(self.witness, service_uid, -1)
        os.chmod(self.witness, 0o700)

    def _write_configs(self, storage: Path) -> None:
        account = self.service_account()
        atomic_write(
            self.remote_config,
            json.dumps(self.render_remote_config(storage), indent=2) + "\n",
            mode=0o640,
            uid=0,
            gid=account.pw_gid,
        )
        atomic_write(
            self.runtime_config,
            json.dumps(self.render_runtime_config(), indent=2) + "\n",
            mode=0o640,
            uid=0,
            gid=account.pw_gid,
        )

    def _write_ollama_tls_config(self) -> None:
        proxy = self.proxy_account()
        atomic_write(
            self.proxy_config,
            self.render_ollama_tls_config(),
            mode=0o640,
            uid=0,
            gid=proxy.pw_gid,
        )

    def _ensure_storage(self, storage: Path) -> None:
        account = self.service_account()
        if storage.exists():
            return
        storage.mkdir(mode=0o700)
        os.chown(storage, account.pw_uid, account.pw_gid)
        os.chmod(storage, 0o700)

    def update_commit(self, commit: str) -> None:
        """Stop, move the clone to a newly approved commit, select fresh storage, start."""
        self._require_root("update-commit")
        if not is_full_sha1(commit):
            raise EternalError("commit must be a full 40-hex SHA-1")
        if commit != self.cfg["NX_APPROVED_COMMIT"]:
            raise EternalError("set NX_APPROVED_COMMIT to the new commit in the host configuration first")
        self._admit("update_commit", release=self.cfg["NX_RELEASE"], commit=commit, network_required=True)
        account, owner = self.service_account(), self.clone_owner()
        with self._op_lock():
            data = self.state.load()
            self._assert_repository_origin()
            self._stop_and_verify()
            self._git("fetch", "-q", "origin", commit)
            self._git("-c", "advice.detachedHead=false", "checkout", "-q", "--detach", commit)
            self._finalize_clone(account.pw_uid, owner.pw_uid, owner.pw_gid)
            self.state.record(data, "update-commit", commit=commit)
            self._start_locked(data, self.cfg["NX_RELEASE"], commit)

    # ---- lifecycle -----------------------------------------------------

    def _systemctl(self, *args: str, check: bool = True) -> Any:
        return self.host.runner.run(["systemctl", *args], check=check)

    def _stop_proxy_after_failure(self, cause: Exception) -> None:
        try:
            result = self._systemctl("stop", TLS_PROXY_UNIT_NAME, check=False)
        except Exception as stop_error:
            raise EternalError(f"{cause}; additionally, stopping the TLS proxy failed: {stop_error}") from None
        if result.returncode != 0:
            raise EternalError(f"{cause}; additionally, stopping the TLS proxy failed")

    def start(self) -> None:
        self._require_root("start")
        release, commit = self.cfg["NX_RELEASE"], self.cfg["NX_APPROVED_COMMIT"]
        self._admit("start", release=release, commit=commit)
        with self._op_lock():
            self._assert_inactive_if_configured()
            self._start_locked(self.state.load(), release, commit)

    def _start_locked(self, data: dict[str, Any], release: str, commit: str) -> None:
        storage = self.storage_dir(release, commit)
        self._write_configs(storage)
        self._ensure_storage(storage)
        self.preflight(release=release, storage=storage, check_ollama=False).raise_if_failed()
        atomic_write(self.host.unit_path, self.render_unit(release, storage), mode=0o644, uid=0, gid=0)
        atomic_write(self.host.tls_unit_path, self.render_ollama_tls_unit(), mode=0o644, uid=0, gid=0)
        self._write_ollama_tls_config()
        atomic_write(self.host.journald_conf, self.render_journald(), mode=0o644, uid=0, gid=0)
        self._systemctl("daemon-reload")
        self._systemctl("start", TLS_PROXY_UNIT_NAME)
        try:
            self._wait_ollama_ready()
        except Exception as exc:
            self._stop_proxy_after_failure(exc)
            raise
        try:
            self._systemctl("start", UNIT_NAME)
        except Exception as exc:
            self._stop_proxy_after_failure(exc)
            raise
        selection = {"release": release, "commit": commit}
        if data.get("current") != selection:
            data["previous"], data["current"] = data.get("current"), selection
        self.state.record(data, "start", **selection)
        self.state.save(data)
        self.wait_ready()

    def _wait_ollama_ready(self) -> None:
        last_failures: list[str] = []

        def ready() -> bool:
            checks = Checks()
            self._check_ollama(checks)
            last_failures[:] = checks.failures
            return not checks.failures

        if not ops.wait_until(ready, timeout=30.0, sleep=self.host.sleep, clock=self.host.clock):
            raise PreflightError(last_failures or ["local Ollama readiness timed out"])

    def wait_ready(self) -> None:
        last: dict[str, Any] = {}

        def ready() -> bool:
            probe = self.host.probe(self.port, "/ready", host_header=self.cfg["NX_EXTERNAL_HOST"])
            last["probe"] = probe
            if probe.status == 503 and any(r in probe.body for r in ("SOURCE_MISMATCH", "INDEX_MISMATCH", "SOURCE_CHANGED")):
                raise EternalError("readiness latched a source/index mismatch; investigate before restart")
            return probe.status == 200

        if not ops.wait_until(ready, timeout=float(self.cfg["NX_READY_TIMEOUT_SECONDS"]), sleep=self.host.sleep, clock=self.host.clock):
            reason = _ready_reason(last.get("probe"))
            raise EternalError(f"not ready within the timeout ({reason}); no automatic rollback was performed")
        info("ready")

    def stop(self) -> None:
        self._require_root("stop")
        with self._op_lock():
            self._stop_and_verify()

    def restart(self) -> None:
        self._require_root("restart")
        release, commit = self.cfg["NX_RELEASE"], self.cfg["NX_APPROVED_COMMIT"]
        self._admit("restart", release=release, commit=commit)
        with self._op_lock():
            self._stop_and_verify()
            self._start_locked(self.state.load(), release, commit)

    def status(self) -> dict[str, Any]:
        active = self._systemctl("is-active", UNIT_NAME, check=False).stdout.strip() or "unknown"
        health = self.host.probe(self.port, "/health", host_header=self.cfg["NX_EXTERNAL_HOST"])
        ready = self.host.probe(self.port, "/ready", host_header=self.cfg["NX_EXTERNAL_HOST"])
        data = self.state.load()
        return {
            "service": SERVICE,
            "environment": self.cfg["ETERNAL_ENVIRONMENT_ID"],
            "unit": active,
            "health": health.status,
            "ready": ready.status,
            "readyReason": _ready_reason(ready),
            "current": data.get("current"),
            "previous": data.get("previous"),
        }

    def health(self) -> bool:
        health = self.host.probe(self.port, "/health", host_header=self.cfg["NX_EXTERNAL_HOST"])
        ready = self.host.probe(self.port, "/ready", host_header=self.cfg["NX_EXTERNAL_HOST"])
        print(json.dumps({"health": health.status, "ready": ready.status, "reason": _ready_reason(ready)}))
        return health.status == 200 and ready.status == 200

    # ---- upgrade / rollback -------------------------------------------

    def upgrade(self, release: str) -> None:
        """Switch to another installed release; storage is keyed by release, so it starts fresh."""
        self._require_root("upgrade")
        if release != self.cfg["NX_RELEASE"]:
            raise EternalError("set NX_RELEASE to the new release in the host configuration first")
        self._admit("upgrade", release=release, commit=self.cfg["NX_APPROVED_COMMIT"])
        with self._op_lock():
            data = self.state.load()
            target_storage = self.storage_dir(release, self.cfg["NX_APPROVED_COMMIT"])
            self.preflight(release=release, storage=target_storage, check_ollama=False).raise_if_failed()
            self._stop_and_verify()
            self.state.record(data, "upgrade", release=release)
            self._start_locked(data, release, self.cfg["NX_APPROVED_COMMIT"])

    def rollback(self) -> None:
        """Return to the previous (release, commit) pair; its bound storage is reused, never deleted."""
        self._require_root("rollback")
        with self._op_lock():
            data = self.state.load()
            previous = data.get("previous")
            if not isinstance(previous, dict):
                raise EternalError("no previous selection recorded")
            release, commit = previous["release"], previous["commit"]
            if release != self.cfg["NX_RELEASE"] or commit != self.cfg["NX_APPROVED_COMMIT"]:
                raise EternalError(f"set NX_RELEASE={release} and NX_APPROVED_COMMIT={commit} in the host configuration first")
            self._admit("rollback", release=release, commit=commit)
            account, owner = self.service_account(), self.clone_owner()
            self._stop_and_verify()
            if self._git("rev-parse", "HEAD").stdout.strip() != commit:
                self._git("-c", "advice.detachedHead=false", "checkout", "-q", "--detach", commit)
                self._finalize_clone(account.pw_uid, owner.pw_uid, owner.pw_gid)
            self.state.record(data, "rollback", release=release, commit=commit)
            self._start_locked(data, release, commit)

    def _assert_inactive_if_configured(self) -> None:
        if self.host.unit_path.exists():
            self._assert_inactive()

    def _assert_inactive(self) -> None:
        status = self._systemctl("is-active", UNIT_NAME, check=False)
        if status.returncode != 3 or status.stdout.strip() != "inactive":
            raise EternalError("Nexus service is not confirmed inactive; refusing configuration changes")
        main_pid = self._systemctl("show", "--property=MainPID", "--value", UNIT_NAME, check=False)
        if main_pid.returncode != 0 or main_pid.stdout.strip() != "0":
            raise EternalError("Nexus service has a residual or unknown main process; refusing configuration changes")

    def _stop_and_verify(self) -> None:
        result = self._systemctl("stop", UNIT_NAME, check=False)
        if result.returncode != 0:
            raise EternalError("Nexus service stop failed; refusing further changes")
        self._assert_inactive()

    # ---- tokens --------------------------------------------------------

    def _load_tokens(self) -> dict[str, Any]:
        if not self.token_file.exists():
            return {"schemaVersion": 1, "tokens": []}
        doc = load_json(self.token_file, "token file")
        errors = validate_token_doc(doc, self.cfg["NX_WORKSPACE_ID"])
        if errors:
            raise EternalError("existing token file is invalid: " + "; ".join(errors))
        return doc

    def _write_tokens(self, doc: dict[str, Any]) -> None:
        errors = validate_token_doc(doc, self.cfg["NX_WORKSPACE_ID"])
        if errors:
            raise EternalError("refusing to write an invalid token file: " + "; ".join(errors))
        account = self.service_account()
        atomic_write(self.token_file, json.dumps(doc, indent=2) + "\n", mode=0o600, uid=account.pw_uid, gid=account.pw_gid)
        info("token file updated; tokens are read at startup, run 'restart' to apply")

    def tokens_add(self, token_id: str, sha256: str, tools: Sequence[str] | None, not_after: str | None) -> None:
        self._require_root("tokens add")
        self._admit("credentials")
        if not is_sha256_hex(sha256):
            raise EternalError("token hash must be 64 lowercase hex characters (never pass the raw token)")
        with self._op_lock():
            doc = self._load_tokens()
            entry: dict[str, Any] = {"id": token_id, "sha256": sha256, "workspaces": [self.cfg["NX_WORKSPACE_ID"]]}
            if tools:
                entry["tools"] = sorted(set(tools))
            if not_after:
                entry["notAfter"] = not_after
            doc["tokens"].append(entry)
            self._write_tokens(doc)

    def tokens_remove(self, token_id: str) -> None:
        self._require_root("tokens remove")
        self._admit("credentials")
        with self._op_lock():
            doc = self._load_tokens()
            before = len(doc["tokens"])
            doc["tokens"] = [t for t in doc["tokens"] if t["id"] != token_id]
            if len(doc["tokens"]) == before:
                raise EternalError("token id not found")
            self._write_tokens(doc)

    # ---- backup / restore ---------------------------------------------

    def backup(self) -> Path:
        """Archive operator state (config, hash-only token file, state). The index is derived data."""
        self._require_root("backup")
        with self._op_lock():
            checks = Checks()
            check_owner_mode(checks, self.backup_dir, "backup directory", uid=self.host.root_uid, mode=0o700)
            checks.raise_if_failed()
            dest = self.backup_dir / f"nexus-{ops.utc_stamp()}.tar.gz"
            fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
                for path in (self.config_dir, self.secrets_dir, self.state.path):
                    if path.exists():
                        tar.add(path, arcname=path.relative_to(self.base).as_posix())
                raw.flush()
            print(str(dest))
            return dest

    def restore(self, archive: Path, target_dir: Path) -> None:
        """Extract an operator-state archive into an isolated, empty directory for review."""
        self._require_root("restore")
        self._admit("restore")
        if ops.path_inside(target_dir, self.base):
            raise EternalError("restore target must be outside NX_BASE_DIR (isolated, non-destructive)")
        if target_dir.exists():
            checks = Checks()
            check_owner_mode(checks, target_dir, "restore target", uid=self.host.root_uid, mode=0o700)
            checks.raise_if_failed()
            if any(target_dir.iterdir()):
                raise EternalError("restore target must be empty or absent")
        else:
            target_dir.mkdir(parents=True, mode=0o700)
        with tarfile.open(archive, mode="r:gz") as tar:
            tar.extractall(target_dir, filter="data")
        info("operator state extracted for review; apply changes only by explicit Owner action")

    # ---- ingress -------------------------------------------------------

    def ingress_plan(self) -> list[str]:
        return ops.tailscale_serve_plan(443, self.port)

    def ingress_check(self) -> tuple[bool, list[str]]:
        return ops.check_tailscale_serve(
            self.host.runner, 443, self.port, [f"{self.cfg['NX_EXTERNAL_HOST']}:443"]
        )


def _ready_reason(probe: ops.Probe | None) -> str | None:
    if probe is None or probe.status is None:
        return "unreachable"
    if probe.status == 200:
        return None
    try:
        reason = json.loads(probe.body).get("reason")
    except (json.JSONDecodeError, AttributeError):
        return f"http {probe.status}"
    return reason if isinstance(reason, str) and re.fullmatch(r"[A-Z_]{1,32}", reason) else f"http {probe.status}"
