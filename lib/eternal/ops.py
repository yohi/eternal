"""Operational helpers shared by service modules: state, probes, ingress checks."""

from __future__ import annotations

import http.client
import json
import os
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .common import EternalError, Runner, atomic_write


def utc_stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")


def utc_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


class StateFile:
    """Host-local operator state (artifact records, current/previous selection).

    Lives outside Git under the service state directory, root-owned 0600.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schemaVersion": 1, "artifacts": {}, "current": None, "previous": None, "history": []}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            raise EternalError(f"state file is unreadable: {self.path}") from None
        if not isinstance(data, dict) or data.get("schemaVersion") != 1:
            raise EternalError(f"state file has an unsupported format: {self.path}")
        data.setdefault("artifacts", {})
        data.setdefault("history", [])
        return data

    def save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(self.path, json.dumps(data, indent=2, sort_keys=True) + "\n", mode=0o600)

    def record(self, data: dict[str, Any], event: str, **fields: Any) -> None:
        entry = {"at": utc_iso(), "event": event, **fields}
        data["history"] = (data.get("history") or [])[-99:] + [entry]


@dataclass(frozen=True)
class Probe:
    status: int | None
    body: str


def http_probe(port: int, path: str, *, host_header: str | None = None, timeout: float = 4.0) -> Probe:
    """GET a loopback health route. Only the status and a bounded body are kept."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        headers = {"Host": host_header} if host_header else {}
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read(512).decode("utf-8", "replace")
        return Probe(response.status, body)
    except OSError:
        return Probe(None, "")
    finally:
        conn.close()


def https_probe(port: int, path: str, *, ca_file: Path, timeout: float = 4.0) -> Probe:
    """GET a verified HTTPS health route on IPv4 loopback."""
    conn: http.client.HTTPSConnection | None = None
    try:
        context = ssl.create_default_context(cafile=str(ca_file))
        conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=context)
        conn.request("GET", path)
        response = conn.getresponse()
        raw_body = response.read(64 * 1024 + 1)
        if len(raw_body) > 64 * 1024:
            return Probe(response.status, "")
        body = raw_body.decode("utf-8", "replace")
        return Probe(response.status, body)
    except (OSError, ssl.SSLError):
        return Probe(None, "")
    finally:
        if conn is not None:
            conn.close()


def wait_until(
    predicate: Callable[[], bool],
    *,
    timeout: float,
    interval: float = 5.0,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> bool:
    deadline = clock() + timeout
    while True:
        if predicate():
            return True
        if clock() >= deadline:
            return False
        sleep(interval)


# --------------------------------------------------------------------------
# Private ingress (Tailscale Serve) - plan and read-only verification
# --------------------------------------------------------------------------


def tailscale_serve_plan(https_port: int, backend_port: int) -> list[str]:
    """Commands the Owner runs after ingress approval. Eternal never runs them implicitly."""
    return [
        f"tailscale serve --bg --https={https_port} http://127.0.0.1:{backend_port}",
        "tailscale funnel status   # must report no Funnel configuration",
    ]


def check_tailscale_serve(runner: Runner, https_port: int, backend_port: int) -> tuple[bool, list[str]]:
    """Read-only check: the HTTPS port proxies to the loopback backend and Funnel is off.

    Returns ``(ok, findings)``. A missing tailscale CLI or unparsable status is
    not OK (UNKNOWN is never reported as success).
    """
    if runner.which("tailscale") is None:
        return False, ["UNKNOWN: tailscale CLI not found"]
    result = runner.run(["tailscale", "serve", "status", "--json"], check=False)
    if result.returncode != 0:
        return False, ["UNKNOWN: tailscale serve status failed"]
    try:
        status = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        return False, ["UNKNOWN: tailscale serve status is not JSON"]
    findings: list[str] = []
    ok = True
    funnel = status.get("AllowFunnel") or {}
    if any(bool(v) for v in funnel.values()):
        ok = False
        findings.append("Funnel is enabled on at least one endpoint (forbidden)")
    expected = f"http://127.0.0.1:{backend_port}"
    matched = False
    for hostport, web in (status.get("Web") or {}).items():
        if not str(hostport).endswith(f":{https_port}"):
            continue
        handlers = (web or {}).get("Handlers") or {}
        for route, handler in handlers.items():
            proxy = (handler or {}).get("Proxy")
            if route == "/" and proxy == expected:
                matched = True
            elif proxy is not None and not str(proxy).startswith("http://127.0.0.1:"):
                ok = False
                findings.append(f"HTTPS :{https_port} proxies to a non-loopback backend")
    if not matched:
        ok = False
        findings.append(f"HTTPS :{https_port} does not proxy / to {expected}")
    tcp = status.get("TCP") or {}
    entry = tcp.get(str(https_port)) or {}
    if entry and entry.get("HTTPS") is not True:
        ok = False
        findings.append(f"TCP :{https_port} is not HTTPS-terminated by Serve")
    if ok:
        findings.append(f"HTTPS :{https_port} -> {expected}; Funnel off")
    return ok, findings


def path_inside(child: Path, parent: Path) -> bool:
    child_r = os.path.realpath(child)
    parent_r = os.path.realpath(parent)
    return child_r == parent_r or child_r.startswith(parent_r.rstrip("/") + "/")
