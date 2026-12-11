"""Fixture helpers: recording fake runner, fixture hosts and configuration files."""

from __future__ import annotations

import json
import os
import shutil
import sys
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "lib"))

from eternal import ops  # noqa: E402
from eternal.common import Result  # noqa: E402

GIB = 1024**3
HOSTNAME = "fixture-host"
IMAGE_A = "sha256:" + "a1" * 32
IMAGE_B = "sha256:" + "b2" * 32
TOKEN_HASH_A = "3f" * 32
TOKEN_HASH_B = "4e" * 32


class FakeRunner:
    """Records argv and answers from ordered (prefix, response) rules."""

    def __init__(self, available: tuple[str, ...] = ("docker", "iptables", "systemctl", "git", "tailscale", "runuser")) -> None:
        self.calls: list[tuple[list[str], dict[str, str] | None]] = []
        self.timeouts: list[tuple[list[str], float | None]] = []
        self.rules: list[tuple[tuple[str, ...], Callable[[list[str]], Result] | Result]] = []
        self.available = set(available)

    def on(self, prefix: tuple[str, ...], response: Callable[[list[str]], Result] | Result) -> FakeRunner:
        self.rules.insert(0, (prefix, response))
        return self

    def run(self, argv, *, env=None, input_text=None, check=True, capture=True, timeout=None):  # noqa: ANN001, ARG002
        argv = list(argv)
        self.calls.append((argv, dict(env) if env else None))
        self.timeouts.append((argv, timeout))
        for prefix, response in self.rules:
            if tuple(argv[: len(prefix)]) == prefix:
                result = response(argv) if callable(response) else response
                break
        else:
            result = Result(0, "", "")
        if check and result.returncode != 0:
            from eternal.common import EternalError

            raise EternalError(f"command failed ({result.returncode}): {' '.join(argv[:3])}")
        return result

    def which(self, name: str) -> str | None:
        return f"/usr/bin/{name}" if name in self.available else None

    def argvs(self) -> list[list[str]]:
        return [c[0] for c in self.calls]

    def find(self, *prefix: str) -> list[list[str]]:
        return [a for a in self.argvs() if tuple(a[: len(prefix)]) == prefix]


def write_mountinfo(path: Path, mounts: dict[str, str]) -> Path:
    lines = []
    for i, (mount_point, fstype) in enumerate(mounts.items(), start=20):
        lines.append(f"{i} 1 8:{i} / {mount_point} rw,relatime shared:{i} - {fstype} /dev/fixture{i} rw")
    path.write_text("\n".join(lines) + "\n")
    return path


def generate_test_tls_material(directory: Path) -> tuple[Path, Path]:
    """Generate an ephemeral CA and server PEM bundle outside the repository."""
    executable = shutil.which("openssl")
    if executable is None:
        raise unittest.SkipTest("OpenSSL is required for TLS permission fixtures")
    directory.mkdir(parents=True, exist_ok=True)

    def run(*args: str) -> None:
        result = subprocess.run(
            [executable, *args],
            cwd=directory,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(f"OpenSSL test-certificate generation failed: {result.stderr.strip()}")

    run(
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
        "-subj", "/CN=Eternal-Temporary-Test-CA",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    )
    run(
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", "server.key", "-out", "server.csr",
        "-subj", "/CN=localhost",
    )
    (directory / "server.ext").write_text(
        "[server_cert]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
    )
    run(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "server.crt", "-days", "1", "-sha256",
        "-extfile", "server.ext", "-extensions", "server_cert",
    )
    server_bundle = directory / "server.pem"
    server_bundle.write_bytes((directory / "server.crt").read_bytes() + (directory / "server.key").read_bytes())
    return directory / "ca.pem", server_bundle


def write_env(path: Path, values: dict[str, str]) -> Path:
    path.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    os.chmod(path, 0o600)
    return path


def admission_doc(service: str, environment: str, **overrides: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schemaVersion": 1,
        "service": service,
        "environment": environment,
        "host": HOSTNAME,
        "ownerDecision": {
            "approved": True,
            "approvedBy": "fixture-owner",
            "approvedAt": "2026-12-10T00:00:00+09:00",
            "actions": [
                "build", "install", "prepare", "update_commit", "start", "restart", "upgrade",
                "rollback", "restore", "credentials", "ingress",
            ],
        },
        "dataScope": "synthetic",
        "artifact": {"approvedImageIds": [IMAGE_A, IMAGE_B], "approvedReleases": [], "approvedWorkspaceCommits": []},
        "build": {"egressApproved": True},
        "network": {"egressApproved": True, "approvedRepositories": ["https://github.com/yohi/nexus.git"]},
        "exposure": {"mode": "tailscale-serve", "approved": True, "funnel": False, "public": False},
        "dependencies": [
            {
                "id": "host_compute",
                "name": "host",
                "provider": "compute.self_hosted",
                "billing": "existing_fixed",
                "monthlyUsd": 0,
                "variableCharges": False,
                "evidence": "fixture: operator-owned host",
            },
            {
                "id": "private_ingress",
                "name": "tailscale",
                "billing": "no_charge",
                "monthlyUsd": 0,
                "variableCharges": False,
                "evidence": "fixture: plan terms recorded",
            },
            {
                "id": "ollama_local",
                "name": "local Ollama",
                "billing": "no_charge",
                "monthlyUsd": 0,
                "variableCharges": False,
                "evidence": "fixture: local service on operator-owned host",
            },
            {
                "id": "chronos_build_downloads",
                "name": "ChronosGraph build downloads",
                "billing": "no_charge",
                "monthlyUsd": 0,
                "variableCharges": False,
                "evidence": "fixture: all pinned build sources reviewed",
            },
            {
                "id": "nexus_build_downloads",
                "name": "Nexus build downloads",
                "billing": "no_charge",
                "monthlyUsd": 0,
                "variableCharges": False,
                "evidence": "fixture: all pinned build sources reviewed",
            },
            {
                "id": "nexus_repository",
                "name": "Nexus source repository",
                "repository": "https://github.com/yohi/nexus.git",
                "billing": "no_charge",
                "monthlyUsd": 0,
                "variableCharges": False,
                "evidence": "fixture: approved public repository",
            },
        ],
    }
    doc.update(overrides)
    return doc


def registry_doc(*, revoked: bool = False) -> dict[str, Any]:
    return {
        "version": 1,
        "projects": ["eternal-synthetic"],
        "credentials": [
            {
                "id": "client-a",
                "principal": "opencode-a",
                "token_sha256": TOKEN_HASH_A,
                "project": "eternal-synthetic",
                "tools": ["memory_save", "memory_search"],
                "expires_at": "2027-03-31T00:00:00+00:00",
                "revoked": revoked,
            }
        ],
    }


class FakeClock:
    def __init__(self, step: float = 5.0) -> None:
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


class ProbeScript:
    """Scripted health probe: maps path -> Probe or callable."""

    def __init__(self, responses: dict[str, ops.Probe] | None = None) -> None:
        self.responses = responses or {}
        self.calls: list[tuple[int, str, str | None]] = []

    def __call__(self, port: int, path: str, *, host_header: str | None = None, timeout: float = 4.0) -> ops.Probe:  # noqa: ARG002
        self.calls.append((port, path, host_header))
        response = self.responses.get(path, ops.Probe(None, ""))
        return response() if callable(response) else response


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._old_umask = os.umask(0o022)
        self.addCleanup(os.umask, self._old_umask)
        self._tmp = tempfile.TemporaryDirectory(prefix="eternal-test-")
        self.tmp = Path(self._tmp.name)
        self.uid = os.getuid()
        self.gid = os.getgid()

    def tearDown(self) -> None:
        for dirpath, dirnames, filenames in os.walk(self.tmp):
            for name in dirnames + filenames:
                path = Path(dirpath, name)
                if not path.is_symlink():
                    try:
                        os.chmod(path, 0o700)
                    except OSError:
                        pass
        self._tmp.cleanup()


def fake_account(name: str, uid: int, gid: int, home: Path) -> SimpleNamespace:
    return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid, pw_dir=str(home))


def write_json(path: Path, doc: Any, mode: int = 0o600) -> Path:
    path.unlink(missing_ok=True)
    path.write_text(json.dumps(doc))
    os.chmod(path, mode)
    return path
