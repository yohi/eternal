"""Shared primitives: fail-closed errors, configuration files, filesystem checks."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

# Filesystems on which SQLite single-writer locking and Nexus storage-ownership
# lease semantics are expected to hold. Anything else is refused.
LOCAL_FILESYSTEMS = frozenset({"ext4", "xfs", "btrfs", "zfs"})

_KEY_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]*$")
_FULL_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")


class EternalError(Exception):
    """A refused operation. The message must never contain secret values."""

    exit_code = 1


class PreflightError(EternalError):
    """One or more fail-closed checks failed."""

    exit_code = 3

    def __init__(self, failures: Sequence[str]) -> None:
        self.failures = list(failures)
        super().__init__("preflight failed: " + "; ".join(self.failures))


class AdmissionError(EternalError):
    """Deployment admission (cost, approval, identity) refused the action."""

    exit_code = 4


class AtomicWriteDurabilityError(EternalError):
    """The destination was replaced, but directory-entry durability is unknown."""


def is_full_sha1(value: str) -> bool:
    return bool(_FULL_SHA1.fullmatch(value))


def is_sha256_hex(value: str) -> bool:
    return bool(_SHA256_HEX.fullmatch(value))


def is_image_id(value: str) -> bool:
    return bool(_IMAGE_ID.fullmatch(value))


def info(message: str) -> None:
    sys.stderr.write(f"eternalctl: {message}\n")


# --------------------------------------------------------------------------
# Command execution (injectable for fixture tests)
# --------------------------------------------------------------------------


@dataclass
class Result:
    returncode: int
    stdout: str = ""
    stderr: str = ""


class Runner:
    """Runs host commands. Tests replace this with a recording fake."""

    def run(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        input_text: str | None = None,
        check: bool = True,
        capture: bool = True,
        timeout: float | None = None,
    ) -> Result:
        full_env = None
        if env is not None:
            full_env = {"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")}
            full_env.update(env)
        try:
            proc = subprocess.run(  # noqa: S603 - argv is constructed, never shell
                list(argv),
                env=full_env,
                input=input_text,
                text=True,
                capture_output=capture,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            raise EternalError(f"required command not found: {argv[0]}") from None
        except subprocess.TimeoutExpired:
            raise EternalError(f"command timed out: {argv[0]}") from None
        result = Result(proc.returncode, proc.stdout or "", proc.stderr or "")
        if check and proc.returncode != 0:
            raise EternalError(f"command failed ({proc.returncode}): {' '.join(argv[:3])}")
        return result

    def which(self, name: str) -> str | None:
        return shutil.which(name)


# --------------------------------------------------------------------------
# Host-local configuration files (KEY=VALUE, no shell evaluation)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class KeySpec:
    required: bool = True
    default: str | None = None
    pattern: str | None = None
    description: str = ""


def parse_env_file(path: Path, schema: Mapping[str, KeySpec]) -> dict[str, str]:
    """Parse a host-local KEY=VALUE file against ``schema``.

    No shell evaluation, interpolation or export syntax is supported. Unknown
    keys, duplicates, missing required keys and pattern mismatches fail closed.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise EternalError(f"configuration file not found: {path}") from None
    except UnicodeDecodeError:
        raise EternalError(f"configuration file unreadable: {path}") from None
    except OSError:
        raise EternalError(f"configuration file unreadable: {path}") from None
    values: dict[str, str] = {}
    errors: list[str] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            errors.append(f"line {lineno}: expected KEY=VALUE")
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if not _KEY_PATTERN.match(key):
            errors.append(f"line {lineno}: invalid key")
            continue
        if key not in schema:
            errors.append(f"line {lineno}: unknown key {key}")
            continue
        if key in values:
            errors.append(f"line {lineno}: duplicate key {key}")
            continue
        if "$" in value or "`" in value:
            errors.append(f"line {lineno}: {key} must not contain shell expansion characters")
            continue
        values[key] = value
    for key, spec in schema.items():
        if key not in values or values[key] == "":
            if spec.required:
                errors.append(f"missing required key {key}")
                continue
            values[key] = spec.default if spec.default is not None else ""
        value = values[key]
        if spec.pattern and value != "" and not re.fullmatch(spec.pattern, value):
            errors.append(f"{key} has an invalid value")
    if errors:
        raise EternalError(f"invalid configuration {path}: " + "; ".join(errors))
    return values


def load_json(path: Path, what: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"), parse_float=Decimal)
    except FileNotFoundError:
        raise EternalError(f"{what} not found: {path}") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise EternalError(f"{what} is unreadable or not valid JSON: {path}") from None


# --------------------------------------------------------------------------
# Atomic file replacement
# --------------------------------------------------------------------------


def atomic_write(
    path: Path,
    content: str | bytes,
    *,
    mode: int,
    uid: int | None = None,
    gid: int | None = None,
) -> None:
    """Write a temp file in the same directory, fsync, set owner/mode, rename, fsync dir.

    Readers that open ``path`` on every request (ChronosGraph registry) observe
    either the old or the new complete file, never a torn write.
    """
    data = content.encode("utf-8") if isinstance(content, str) else content
    directory = path.parent
    tmp = directory / f".{path.name}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if uid is not None or gid is not None:
            os.chown(tmp, -1 if uid is None else uid, -1 if gid is None else gid)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    try:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as error:
        raise AtomicWriteDurabilityError(
            f"file replaced but durability is unconfirmed: {path}"
        ) from error
    try:
        try:
            os.fsync(dir_fd)
        except OSError as error:
            raise AtomicWriteDurabilityError(
                f"file replaced but durability is unconfirmed: {path}"
            ) from error
    finally:
        os.close(dir_fd)


@contextmanager
def operation_lock(lock_path: Path) -> Iterator[None]:
    """Exclusive, non-blocking per-service operation lock (one operator action at a time)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise EternalError("another eternalctl operation holds the service lock") from None
        yield
    finally:
        os.close(fd)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------
# Filesystem checks
# --------------------------------------------------------------------------


@dataclass
class Checks:
    """Collects fail-closed check failures and reports them together."""

    failures: list[str] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)

    def require(self, condition: bool, ok: str, failure: str) -> bool:
        if condition:
            self.passed.append(ok)
        else:
            self.failures.append(failure)
        return condition

    def fail(self, failure: str) -> None:
        self.failures.append(failure)

    def raise_if_failed(self) -> None:
        if self.failures:
            raise PreflightError(self.failures)


def _unescape_mount(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), value)


def filesystem_type(path: Path, mountinfo: Path = Path("/proc/self/mountinfo")) -> str | None:
    """Return the filesystem type of the mount containing ``path`` (longest prefix)."""
    try:
        lines = mountinfo.read_text().splitlines()
    except OSError:
        return None
    target = os.path.realpath(path)
    best: tuple[int, str] | None = None
    for line in lines:
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        fields = left.split()
        right_fields = right.split()
        if len(fields) < 5 or not right_fields:
            continue
        mount_point = _unescape_mount(fields[4])
        inside = target == mount_point or target.startswith(mount_point.rstrip("/") + "/")
        if inside and (best is None or len(mount_point) >= best[0]):
            best = (len(mount_point), right_fields[0])
    return None if best is None else best[1]


def free_bytes(path: Path) -> int:
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def check_local_fs(
    checks: Checks,
    path: Path,
    label: str,
    *,
    mountinfo: Path,
    allowed: frozenset[str] = LOCAL_FILESYSTEMS,
) -> None:
    fstype = filesystem_type(path, mountinfo)
    checks.require(
        fstype in allowed,
        f"{label} is on a local filesystem ({fstype})",
        f"{label} filesystem {fstype or 'unknown'} is not an approved local filesystem",
    )


def check_free_space(
    checks: Checks,
    path: Path,
    label: str,
    min_gib: float,
    free_fn: Callable[[Path], int] = free_bytes,
) -> None:
    try:
        available = free_fn(path)
    except OSError:
        checks.fail(f"{label}: free space cannot be determined")
        return
    gib = available / (1024**3)
    checks.require(
        gib >= min_gib,
        f"{label} free space {gib:.1f} GiB >= {min_gib} GiB",
        f"{label} free space {gib:.1f} GiB is below the required {min_gib} GiB",
    )


def check_owner_mode(
    checks: Checks,
    path: Path,
    label: str,
    *,
    uid: int | None = None,
    gid: int | None = None,
    mode: int | None = None,
    forbid_bits: int = 0,
    kind: str = "dir",
) -> os.stat_result | None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        checks.fail(f"{label} does not exist")
        return None
    except OSError:
        checks.fail(f"{label} cannot be inspected")
        return None
    if stat.S_ISLNK(st.st_mode):
        checks.fail(f"{label} must not be a symlink")
        return None
    is_kind = stat.S_ISDIR(st.st_mode) if kind == "dir" else stat.S_ISREG(st.st_mode)
    if not checks.require(is_kind, f"{label} is a {kind}", f"{label} is not a {kind}"):
        return None
    if uid is not None:
        checks.require(st.st_uid == uid, f"{label} owner uid {uid}", f"{label} owner uid is {st.st_uid}, expected {uid}")
    if gid is not None:
        checks.require(st.st_gid == gid, f"{label} group gid {gid}", f"{label} group gid is {st.st_gid}, expected {gid}")
    perm = stat.S_IMODE(st.st_mode)
    if mode is not None:
        checks.require(perm == mode, f"{label} mode {mode:04o}", f"{label} mode is {perm:04o}, expected {mode:04o}")
    if forbid_bits:
        checks.require(
            not perm & forbid_bits,
            f"{label} has no forbidden permission bits",
            f"{label} mode {perm:04o} grants forbidden permissions",
        )
    return st


def ensure_dir(path: Path, *, mode: int, uid: int, gid: int) -> None:
    """Create (or fix) a directory with exact ownership and mode. Never deletes content."""
    path.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise EternalError(f"refusing symlinked directory: {path}")
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def require_root(action: str) -> None:
    if os.geteuid() != 0:
        raise EternalError(f"{action} must run as root on the target host")
