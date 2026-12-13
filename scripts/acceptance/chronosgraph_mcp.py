#!/usr/bin/env python3
"""ChronosGraph MCP acceptance client (Local Pilot D-4 reuse).

Runbook: docs/operations/chronos-graph.md. Upstream contract:
https://github.com/yohi/chronos-graph/blob/v3.3.1/docs/remote-mcp.md
(pinned upstream commit 6f9ed86f2b157e8cfb86287934b458a36624f26f).

Safety rules implemented by this script (see the runbook section
"Local pilot tooling"):

- stdlib-only; talks to the loopback HTTP endpoint of the admitted service;
- the Bearer token is read from a 0600 regular file owned by the invoking
  user, or from stdin — never from argv, logs, stored payloads or evidence;
- runs are restricted to the synthetic pilot project (``eternal-synthetic``);
  a fixed out-of-scope project name is only used for the read-only refusal
  test and is never saved to;
- writes happen only with ``--allow-write`` plus an ``--evidence-dir``, and
  only after the read-only gates (health, denials, initialization, stateless,
  tool set, cross-project refusal) have passed; ``--allow-write`` and
  ``--resume-marker`` are mutually exclusive;
- before the save the marker is persisted to evidence and a search must show
  the marker absent (duplicate-marker check); then the save runs exactly
  once and is never retried;
- save outcomes follow the contract classes: CONFIRMED only when the
  upstream save response is ``{"saved": 1, "results": [...]}`` with a valid
  JSON-RPC 2.0 response; REJECTED for tool errors that guarantee no write
  (unknown_tool, invalid_arguments, forbidden, project_not_authorized,
  busy); UNKNOWN_OUTCOME for timeouts, disconnects and malformed or unclear
  responses (including tool errors without a non-write guarantee, such as
  ``timeout`` or ``internal_error``). An unknown outcome is never retried;
- the memory id is recorded only from an independent client's search
  (exactly one exact-content match carrying a ``memory_id``); save
  responses are never parsed for ids;
- server response text is never copied into evidence; only bounded truth
  values (status codes, flags, counts) are recorded;
- evidence directories are created 0700 and their files 0600 (atomic
  writes with fsync); a non-empty or existing evidence directory is refused
  (never overwritten; recovery runbook section 11);
- responses are size-capped; embeddings and full payloads are not printed;
- this script never touches Docker, the live database, credentials or
  admission records.

Modes:
- default: read-only acceptance (health, denial paths, initialize, stateless,
  tool set, cross-project denial, final health, optional log scan);
- ``--allow-write``: adds one ``memory_save`` and an independent-client
  exact-match search (T10/T11);
- ``--resume-marker``: search-only verification of a previously saved marker;
- ``--probe-file``/``--probe-stdin``: minimal initialize + initialized
  notification + search used by the isolated restore acceptance; prints one
  machine-readable JSON object to stdout.
"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import secrets
import stat as stat_module
import sys
import uuid
from datetime import datetime, UTC
from pathlib import Path
from urllib.parse import urlsplit

PROTOCOL_DEFAULT = "2025-11-25"
SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")
EXPECTED_TOOLS = frozenset({"memory_save", "memory_search"})
ALLOWED_PROJECTS = frozenset({"eternal-synthetic"})
OUT_OF_SCOPE_PROJECT = "eternal-synthetic-out-of-scope"
MAX_BODY_BYTES = 2_000_000
DEFAULT_TIMEOUT = 45.0  # the upstream request timeout is 30 s; this covers it plus observed latency
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
JSONRPC_VERSION = "2.0"
TOKEN_FILE_MODE = 0o600

# Upstream fixed tool-error codes (dispatch.py ERROR_CODES). Codes that prove
# no write happened (a refusal before or without any persisted memory):
REJECT_TOOL_CODES = frozenset({"unknown_tool", "invalid_arguments", "forbidden", "project_not_authorized", "busy"})

# Save outcome classes (task ETERNAL_PR9_ACCEPTANCE_CONTRACT_CORRECTION, F-106).
NOT_ATTEMPTED = "NOT_ATTEMPTED"
ATTEMPTED = "ATTEMPTED"
CONFIRMED = "CONFIRMED"
REJECTED = "REJECTED"
UNKNOWN_OUTCOME = "UNKNOWN_OUTCOME"

PASS = "PASS"
FAIL = "FAIL"
SKIPPED = "SKIPPED"


class AcceptanceError(Exception):
    """Configuration or contract error; exit code 2."""


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise AcceptanceError("timeout must be a finite positive number of seconds")
    return float(timeout)


def _read_token_file(path: Path) -> str:
    """Read the token only from a 0600 regular file owned by the invoking user."""
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        if not stat_module.S_ISREG(info.st_mode):
            raise AcceptanceError("token file must be a regular file (no symlinks or special files)")
        if info.st_uid != os.getuid():
            raise AcceptanceError("token file must be owned by the invoking user")
        if info.st_mode & 0o777 != TOKEN_FILE_MODE:
            raise AcceptanceError("token file must have mode 0600 (read/write for the owner only)")
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1
            return handle.read().strip()
    except OSError as exc:
        raise AcceptanceError(f"token file unreadable: {type(exc).__name__}") from None
    finally:
        if fd >= 0:
            os.close(fd)


def _check_path_arg(name: str, value: Path | None) -> Path | None:
    """Return a canonical CLI path only when it stays inside the working directory."""
    if value is None:
        return None
    if not value.is_absolute() or ".." in value.parts:
        raise AcceptanceError(f"{name} must be an absolute path without '..' components")
    if value.is_symlink():
        if name == "--token-file":
            raise AcceptanceError("--token-file must be a regular file (no symlinks)")
        raise AcceptanceError(f"{name} must not be a symlink")
    try:
        root = os.path.realpath(os.getcwd())
        resolved = os.path.realpath(value)
    except (OSError, RuntimeError) as exc:
        raise AcceptanceError(f"{name} cannot be resolved: {type(exc).__name__}") from None
    root_prefix = root if root.endswith(os.sep) else root + os.sep
    if resolved != root and not resolved.startswith(root_prefix):
        raise AcceptanceError(f"{name} must resolve inside the working directory")
    return Path(resolved)


class MCPClient:
    """Minimal stateless Streamable-HTTP MCP client (JSON responses)."""

    def __init__(self, host: str, port: int, path: str, token: str, protocol: str, timeout: float) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.token = token
        self.protocol = protocol if protocol in SUPPORTED_PROTOCOLS else PROTOCOL_DEFAULT
        self.timeout = _validate_timeout(timeout)
        self._next_id = 0

    def request(
        self,
        method: str,
        params: dict | None = None,
        *,
        notification: bool = False,
        headers: dict[str, str] | None = None,
        skip_token: bool = False,
        wrong_token: bool = False,
        override_host: str | None = None,
    ) -> tuple[int, dict | list | None, dict[str, str]]:
        self._next_id += 1
        body_obj: dict = {"jsonrpc": JSONRPC_VERSION, "method": method}
        if params is not None:
            body_obj["params"] = params
        expected_id: int | None = None
        if not notification:
            expected_id = self._next_id
            body_obj["id"] = expected_id
        extra: dict[str, str] = {}
        if override_host:
            extra["Host"] = override_host
        if headers:
            extra.update(headers)
        if not skip_token:
            token = self.token if not wrong_token else ("x" * 32) + secrets.token_hex(8)
            extra["Authorization"] = f"Bearer {token}"
        body = json.dumps(body_obj, ensure_ascii=True)
        conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            conn.request(
                "POST",
                self.path,
                body=body.encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                    "Connection": "close",
                    **({} if notification else {"MCP-Protocol-Version": self.protocol}),
                    **extra,
                },
            )
            response = conn.getresponse()
            status = response.status
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            if status != 200:
                conn.close()
                return status, None, response_headers
            raw = response.read(MAX_BODY_BYTES + 1)
        except Exception:
            conn.close()
            raise
        if len(raw) > MAX_BODY_BYTES:
            conn.close()
            raise AcceptanceError("response body exceeds the configured cap; refusing to parse it")
        payload = _parse_payload(raw, response_headers.get("content-type", ""))
        conn.close()
        if status == 200 and not notification:
            _validate_response(payload, expected_id)
        return status, payload, response_headers

    def close(self) -> None:  # kept for symmetry; connections are closed per request
        return None


def _validate_response(payload: dict | list | None, expected_id: int | None) -> None:
    """A 200 response must carry JSON-RPC 2.0 and echo the request id."""
    if not isinstance(payload, dict):
        raise AcceptanceError("HTTP 200 response is not a JSON-RPC object")
    if payload.get("jsonrpc") != JSONRPC_VERSION:
        raise AcceptanceError("HTTP 200 response has an invalid JSON-RPC version")
    if expected_id is None or payload.get("id") != expected_id:
        raise AcceptanceError("HTTP 200 response id does not match the request id")


def _parse_payload(raw: bytes, content_type: str) -> dict | list | None:
    text = raw.decode("utf-8", errors="replace")
    if "text/event-stream" in content_type:
        events = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        return json.loads(events[-1]) if events else None
    if not text.strip():
        return None
    return json.loads(text)


def _rpc_error(payload: dict | list | None) -> bool:
    return isinstance(payload, dict) and isinstance(payload.get("error"), dict)


def _result_text(payload: dict | list | None) -> str:
    if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
        content = payload["result"].get("content")
        if isinstance(content, list) and content and isinstance(content[0], dict):
            text = content[0].get("text")
            return text if isinstance(text, str) else ""
    return ""


def _is_tool_error(payload: dict | list | None) -> bool:
    return isinstance(payload, dict) and isinstance(payload.get("result"), dict) and payload["result"].get("isError") is True


def _tool_payload(payload: dict | list | None) -> object:
    """Decode the successful tool result text; return None when unclear."""
    if _is_tool_error(payload):
        return None
    try:
        return json.loads(_result_text(payload))
    except (json.JSONDecodeError, ValueError):
        return None


def _result_items(payload: dict | list | None) -> list:
    data = _tool_payload(payload)
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        return data["results"]
    return []


def _exact_matches(payload: dict | list | None, marker: str) -> int:
    return sum(1 for item in _result_items(payload) if isinstance(item, dict) and item.get("content") == marker)


def _result_memory_ids(payload: dict | list | None, marker: str) -> set[str]:
    return {
        item["memory_id"]
        for item in _result_items(payload)
        if isinstance(item, dict)
        and item.get("content") == marker
        and isinstance(item.get("memory_id"), str)
        and item["memory_id"]
    }


def _save_outcome(save_status: int, payload: dict | list | None) -> tuple[str, str]:
    """Classify one save attempt against the pinned upstream contract.

    Never parses ids out of the save response; the upstream save result has
    no id field and id mining would be a contract violation.
    """
    if save_status != 200:
        return UNKNOWN_OUTCOME, f"http_status={save_status}"
    if isinstance(payload, dict) and "error" in payload:
        return UNKNOWN_OUTCOME, "rpc_error_response"
    if _is_tool_error(payload):
        code = _result_text(payload).strip()
        if code in REJECT_TOOL_CODES:
            return REJECTED, "tool_refusal_without_write"
        # e.g. "timeout" or "internal_error": whether the memory persisted is unknown.
        return UNKNOWN_OUTCOME, "tool_error_without_non_write_guarantee"
    data = _tool_payload(payload)
    if (
        not isinstance(data, dict)
        or type(data.get("saved")) is not int
        or data["saved"] != 1
        or not isinstance(data.get("results"), list)
    ):
        return UNKNOWN_OUTCOME, "malformed_or_unclear_save_response"
    return CONFIRMED, "saved=1"


def _add(
    checks: list[dict],
    test_id: str,
    name: str,
    ok: bool,
    detail: str = "",
    status: str = PASS,
) -> None:
    if not ok and status == PASS:
        status = FAIL
    checks.append({"id": test_id, "name": name, "status": status, "detail": detail})


def http_status(host: str, port: int, route: str, timeout: float) -> int:
    if host not in LOOPBACK_HOSTS or not 1 <= int(port) <= 65535:
        raise AcceptanceError("only loopback endpoints are probed")
    conn = http.client.HTTPConnection(host, port, timeout=_validate_timeout(timeout))
    try:
        conn.request("GET", route, headers={"Accept": "application/json"})
        return conn.getresponse().status
    finally:
        conn.close()


def _init_params(protocol: str) -> dict:
    return {
        "protocolVersion": protocol,
        "capabilities": {},
        "clientInfo": {"name": "eternal-acceptance", "version": "1.0"},
    }


def run(
    endpoint: tuple[str, int, str],
    token: str,
    *,
    protocol: str,
    project: str,
    allow_write: bool = False,
    resume_marker: str | None = None,
    expected_memory_id: str | None = None,
    evidence_dir: Path | None = None,
    logs_file: Path | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[int, dict]:
    """Run the acceptance suite; return (exit_code, evidence)."""
    if endpoint[0] not in LOOPBACK_HOSTS:
        raise AcceptanceError("endpoint must be a loopback address")
    if project not in ALLOWED_PROJECTS:
        raise AcceptanceError(
            f"project {project!r} is out of scope; acceptance is restricted to the synthetic pilot project "
            f"({', '.join(sorted(ALLOWED_PROJECTS))})"
        )
    if allow_write and resume_marker:
        raise AcceptanceError("--allow-write and --resume-marker are mutually exclusive")
    if allow_write and evidence_dir is None:
        raise AcceptanceError("--allow-write requires --evidence-dir (the marker must be recorded before saving)")
    _validate_timeout(timeout)
    if logs_file is not None:
        try:
            with logs_file.open("r", encoding="utf-8", errors="replace"):
                pass
        except OSError as exc:
            raise AcceptanceError(f"logs file unreadable: {type(exc).__name__}") from None
    checks: list[dict] = []
    marker: str | None = resume_marker
    saved = False

    evidence: dict = {
        "script": "chronosgraph_mcp.py",
        "endpoint": {"host": endpoint[0], "port": endpoint[1], "path": endpoint[2]},
        "protocol": protocol,
        "project": project,
        "write_consent": allow_write,
        "started_at": _now(),
        "marker": None,
        "memory_id": None,
        "saved": False,
        "save_outcome": None,
        "protocol_negotiated": None,
        "results": checks,
    }
    host, port, path = endpoint

    if evidence_dir is not None:
        evidence_dir = evidence_dir.resolve()
        if evidence_dir.exists():
            raise AcceptanceError(
                f"evidence directory {evidence_dir} already exists; choose a new directory (recovery runbook section 11)"
            )
        evidence_dir.mkdir(parents=True)
        evidence_dir.chmod(0o700)
    if resume_marker:
        evidence["marker"] = marker

    client = MCPClient(host, port, path, token, protocol, timeout)

    # T01 health and readiness; a not-ready service stops the run early.
    try:
        health = http_status(host, port, "/healthz", timeout)
        ready = http_status(host, port, "/readyz", timeout)
    except Exception as exc:  # noqa: BLE001 - only the exception type is reported
        _add(checks, "T01", "health and readiness", False, f"exception: {type(exc).__name__}")
        raise AcceptanceError("service is not healthy; acceptance stopped") from exc
    _add(checks, "T01", "health and readiness", health == 200 and ready == 200, f"healthz={health} readyz={ready}")
    if not (health == 200 and ready == 200):
        raise AcceptanceError("service is not healthy; acceptance stopped")

    # T02 missing token
    status, _, _ = client.request("initialize", _init_params(protocol), skip_token=True)
    _add(checks, "T02", "missing token rejected", status == 401, f"status={status}")

    # T03 invalid token
    status, _, _ = client.request("initialize", _init_params(protocol), wrong_token=True)
    _add(checks, "T03", "invalid token rejected", status == 401, f"status={status}")

    # T04 unapproved Host
    status, _, _ = client.request("initialize", _init_params(protocol), override_host="attacker.invalid")
    _add(checks, "T04", "unapproved Host rejected", status == 421, f"status={status}")

    # T05 unapproved Origin
    status, _, _ = client.request("initialize", _init_params(protocol), headers={"Origin": "https://attacker.example.invalid"})
    _add(checks, "T05", "unapproved Origin rejected", status == 403, f"status={status}")

    # T06 initialization (response validated as JSON-RPC 2.0 with a matching id)
    status, payload, headers = client.request("initialize", _init_params(protocol))
    negotiated = ""
    if status == 200 and isinstance(payload, dict) and not _rpc_error(payload) and isinstance(payload.get("result"), dict):
        negotiated = str(payload["result"].get("protocolVersion", ""))
        if negotiated in SUPPORTED_PROTOCOLS:
            _add(checks, "T06", "MCP initialization", True, "protocol_supported=true")
            evidence["protocol_negotiated"] = negotiated
            client.protocol = negotiated
        else:
            _add(checks, "T06", "MCP initialization", False, "protocol_supported=false")
    else:
        _add(checks, "T06", "MCP initialization", False, f"status={status} rpc_error={_rpc_error(payload)}")

    initialized_status, _, _ = client.request("notifications/initialized", None, notification=True)
    _add(checks, "T06b", "initialized notification acknowledged", initialized_status == 202, f"status={initialized_status}")

    # T07 stateless responses; no session id is issued
    status, payload, headers2 = client.request("initialize", _init_params(protocol))
    ok = (
        status == 200
        and isinstance(payload, dict)
        and not _rpc_error(payload)
        and "mcp-session-id" not in headers
        and "mcp-session-id" not in headers2
    )
    _add(checks, "T07", "stateless MCP responses", ok)

    # T08 exact tool set
    status, payload, _ = client.request("tools/list", {})
    tools: set[str | None] = set()
    if status == 200 and isinstance(payload, dict) and not _rpc_error(payload):
        items = (payload.get("result") or {}).get("tools", [])
        tools = {tool.get("name") for tool in items if isinstance(tool, dict)}
    tool_summary = f"tool_count={len(tools)} expected_tools_match=false" if tools != EXPECTED_TOOLS else ""
    _add(checks, "T08", "exact tool set", tools == EXPECTED_TOOLS, tool_summary)

    # T09 cross-project access denied (read-only search on the fixed out-of-scope project)
    status, payload, _ = client.request(
        "tools/call",
        {"name": "memory_search", "arguments": {"query": "residual probe", "project": OUT_OF_SCOPE_PROJECT, "top_k": 10}},
    )
    refusal_reported = _result_text(payload).strip() == "project_not_authorized"
    ok = status == 200 and _is_tool_error(payload) and refusal_reported
    _add(checks, "T09", "cross-project access rejected", ok, "" if ok else f"status={status} refusal_reported={refusal_reported}")

    # The save runs only when the read-only gates above all passed (F-104).
    gates_passed = all(item["status"] == PASS for item in checks)

    # T10 synthetic memory saved (exactly once; unknown outcome on unknown; never retried)
    if allow_write and not gates_passed:
        _add(checks, "T10", "synthetic memory saved", False, "save blocked: read-only gates failed", status=NOT_ATTEMPTED)
        evidence["save_outcome"] = NOT_ATTEMPTED
    elif allow_write:
        assert marker is None  # --allow-write and --resume-marker are mutually exclusive
        marker = f"eternal-synthetic marker {uuid_hex()}"
        evidence["marker"] = marker
        if evidence_dir is not None:
            # Pre-save persistence: the marker is on disk before anything is written.
            _write_evidence(evidence_dir, evidence)

        # T10a pre-save duplicate-marker check: the marker must not already exist.
        try:
            dup_status, dup_payload, _ = client.request(
                "tools/call",
                {"name": "memory_search", "arguments": {"query": marker, "project": project, "top_k": 10}},
            )
            dup_data = _tool_payload(dup_payload)
            dup_exact = _exact_matches(dup_payload, marker)
        except Exception as exc:  # noqa: BLE001
            _add(checks, "T10a", "pre-save marker uniqueness", False, f"check inconclusive: {type(exc).__name__}", status=NOT_ATTEMPTED)
            evidence["save_outcome"] = NOT_ATTEMPTED
            evidence["finished_at"] = _now()
            if evidence_dir is not None:
                _write_evidence(evidence_dir, evidence)
            return 1, evidence
        dup_response_ok = dup_status == 200 and isinstance(dup_data, dict) and isinstance(dup_data.get("results"), list)
        if not dup_response_ok or dup_exact != 0:
            detail = f"inconclusive={not dup_response_ok} exact_matches={dup_exact}"
            _add(checks, "T10a", "pre-save marker uniqueness", False, detail, status=NOT_ATTEMPTED)
            evidence["save_outcome"] = NOT_ATTEMPTED
            evidence["finished_at"] = _now()
            if evidence_dir is not None:
                _write_evidence(evidence_dir, evidence)
            return 1, evidence
        _add(checks, "T10a", "pre-save marker uniqueness", True)

        save_args = {
            "content": marker,
            "source": "manual",
            "project": project,
            "tags": ["eternal-pilot", "synthetic"],
            "importance": 0.8,
        }
        evidence["save_outcome"] = ATTEMPTED
        if evidence_dir is not None:
            _write_evidence(evidence_dir, evidence)
        try:
            save_status, save_payload, _ = client.request("tools/call", {"name": "memory_save", "arguments": save_args})
        except Exception as exc:  # noqa: BLE001 - timeout, connection reset
            _add(checks, "T10", "synthetic memory saved", False, f"exception: {type(exc).__name__}", status=UNKNOWN_OUTCOME)
            evidence["save_outcome"] = UNKNOWN_OUTCOME
            evidence["finished_at"] = _now()
            if evidence_dir is not None:
                _write_evidence(evidence_dir, evidence)
            return 4, evidence
        outcome, detail = _save_outcome(save_status, save_payload)
        _add(checks, "T10", "synthetic memory saved", outcome == CONFIRMED, f"outcome={detail}", status=outcome)
        evidence["save_outcome"] = outcome
        saved = outcome == CONFIRMED
        evidence["saved"] = saved
        if evidence_dir is not None:
            _write_evidence(evidence_dir, evidence)

    # T11 independent client retrieves the exact memory (also the resume verification path).
    # The memory id is recorded only from this search, never from the save response (F-101).
    if saved or resume_marker:
        assert marker is not None
        second = MCPClient(host, port, path, token, client.protocol, timeout)
        failed_stage = "initialize"
        t11_exception: str | None = None
        search_attempted = False
        try:
            handshake_status, handshake_payload, _ = second.request("initialize", _init_params(second.protocol))
            negotiated_b = ""
            if handshake_status == 200 and isinstance(handshake_payload, dict) and isinstance(handshake_payload.get("result"), dict):
                negotiated_b = str(handshake_payload["result"].get("protocolVersion", ""))
            _add(checks, "T11a", "independent client initialize", negotiated_b in SUPPORTED_PROTOCOLS, f"negotiated={negotiated_b!r}")
            if negotiated_b in SUPPORTED_PROTOCOLS:
                second.protocol = negotiated_b
            failed_stage = "initialized notification"
            init_status, _, _ = second.request("notifications/initialized", None, notification=True)
            _add(checks, "T11b", "independent client initialized notification", init_status == 202, f"status={init_status}")
            failed_stage = "search"
            search_attempted = True
            status, payload, _ = second.request(
                "tools/call",
                {"name": "memory_search", "arguments": {"query": marker, "project": project, "top_k": 10}},
            )
        except Exception as exc:  # noqa: BLE001 - transport or protocol failure on the verification path
            t11_exception = type(exc).__name__
            if failed_stage == "initialize":
                _add(checks, "T11a", "independent client initialize", False, f"exception: {t11_exception}")
                _add(checks, "T11b", "independent client initialized notification", True, "skipped", status=SKIPPED)
            elif failed_stage == "initialized notification":
                _add(checks, "T11b", "independent client initialized notification", False, f"exception: {t11_exception}")
            status, payload = 0, None
        if not search_attempted:
            _add(
                checks,
                "T11",
                "independent client retrieved exact memory",
                True,
                f"skipped after {failed_stage} exception: {t11_exception}",
                status=SKIPPED,
            )
            evidence["memory_id"] = None
        else:
            handshake_ok = all(item["status"] == PASS for item in checks if item["id"] in ("T11a", "T11b"))
            matches = _exact_matches(payload, marker)
            ids = _result_memory_ids(payload, marker)
            id_ok = expected_memory_id is None or ids == {expected_memory_id}
            ok = (
                status == 200
                and handshake_ok
                and not _is_tool_error(payload)
                and not _rpc_error(payload)
                and matches == 1
                and len(ids) == 1
                and id_ok
            )
            _add(
                checks,
                "T11",
                "independent client retrieved exact memory",
                ok,
                f"exception: {t11_exception}" if t11_exception else f"exact_matches={matches} ids={len(ids)} id_match={id_ok}",
            )
            if ok and matches == 1 and len(ids) == 1:
                evidence["memory_id"] = next(iter(ids))
            else:
                evidence["memory_id"] = None
    else:
        _add(
            checks,
            "T11",
            "independent client retrieved exact memory",
            True,
            "skipped (no save performed and no resume marker)",
            status=SKIPPED,
        )

    # T12 final health
    try:
        ready = http_status(host, port, "/readyz", timeout)
        _add(checks, "T12", "final health and readiness", ready == 200, f"readyz={ready}" if ready != 200 else "")
    except Exception as exc:  # noqa: BLE001 - only the exception type is reported
        _add(checks, "T12", "final health and readiness", False, f"exception: {type(exc).__name__}")

    # T13 retained logs contain neither the token nor the complete marker
    if logs_file is not None:
        try:
            logs = logs_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            _add(checks, "T13", "token and marker absent from retained logs", False, f"exception: {type(exc).__name__}")
        else:
            token_absent = token not in logs
            marker_absent = marker is None or marker not in logs
            missing = sorted([name for name, absent in (("token", token_absent), ("marker", marker_absent)) if not absent])
            _add(checks, "T13", "token and marker absent from retained logs", token_absent and marker_absent, f"leaked={','.join(missing)}")
    else:
        _add(checks, "T13", "token and marker absent from retained logs", True, "skipped (no --logs-file)", status=SKIPPED)

    evidence["finished_at"] = _now()
    evidence["saved"] = saved
    if evidence_dir is not None:
        _write_evidence(evidence_dir, evidence)

    if any(item["status"] == FAIL for item in checks):
        return 1, evidence
    if any(item["status"] in (REJECTED, NOT_ATTEMPTED) for item in checks):
        return 1, evidence
    if any(item["status"] == UNKNOWN_OUTCOME for item in checks):
        return 4, evidence
    return 0, evidence


def _parse_probe(text: str) -> dict:
    try:
        probe = json.loads(text)
    except json.JSONDecodeError:
        raise AcceptanceError("probe payload is not valid JSON") from None
    if not isinstance(probe, dict) or not isinstance(probe.get("query"), str) or not probe["query"].strip():
        raise AcceptanceError("probe payload must contain a non-empty 'query'")
    project = probe.get("project")
    if project is not None and not isinstance(project, str):
        raise AcceptanceError("probe project must be a string or null")
    if project is not None and project not in ALLOWED_PROJECTS:
        raise AcceptanceError(f"project {project!r} is out of scope; probe is restricted to the synthetic pilot project")
    top_k = probe.get("top_k", 10)
    if type(top_k) is not int:
        raise AcceptanceError("probe top_k must be an integer")
    return probe


def run_probe(
    endpoint: tuple[str, int, str],
    token: str,
    *,
    protocol: str,
    query: str,
    project: str,
    top_k: int,
    timeout: float,
) -> int:
    """Minimal initialize + initialized notification + search (inside an isolated container)."""
    if endpoint[0] not in LOOPBACK_HOSTS:
        raise AcceptanceError("endpoint must be a loopback address")
    if project not in ALLOWED_PROJECTS:
        raise AcceptanceError("project is out of scope; probe is restricted to the synthetic pilot project")
    _validate_timeout(timeout)
    host, port, path = endpoint
    client = MCPClient(host, port, path, token, protocol, timeout)
    out: dict[str, object] = {"endpoint": path, "initialized": False, "status": None, "search": None}
    try:
        status, payload, _ = client.request("initialize", _init_params(protocol))
        result = payload.get("result") if isinstance(payload, dict) else None
        negotiated = result.get("protocolVersion") if isinstance(result, dict) else None
        if (
            status != 200
            or _rpc_error(payload)
            or not isinstance(negotiated, str)
            or negotiated not in SUPPORTED_PROTOCOLS
        ):
            out["status"] = status
            out["search"] = {"error": "initialize_failed"}
            print(json.dumps(out, ensure_ascii=True))
            return 1
        client.protocol = negotiated
        nstatus, _, _ = client.request("notifications/initialized", None, notification=True)
        out["initialized"] = nstatus == 202
        status, payload, _ = client.request(
            "tools/call",
            {"name": "memory_search", "arguments": {"query": query, "project": project, "top_k": top_k}},
        )
        out["status"] = status
        if status == 200 and not _is_tool_error(payload) and not _rpc_error(payload):
            out["search"] = {
                "results": [
                    {"memory_id": item.get("memory_id"), "exact": item.get("content") == query}
                    for item in _result_items(payload)
                ]
            }
        else:
            out["search"] = {"error": "tool_error" if _is_tool_error(payload) else "rpc_or_transport_error"}
    except Exception as exc:  # noqa: BLE001
        out["search"] = {"error": f"{type(exc).__name__}"}
    print(json.dumps(out, ensure_ascii=True))
    return 0 if out["initialized"] and isinstance(out["search"], dict) and "results" in out["search"] else 1


def uuid_hex() -> str:
    return uuid.uuid4().hex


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


def _write_evidence(directory: Path, evidence: dict) -> None:
    directory.chmod(0o700)
    _atomic_write(directory / "result.json", json.dumps(evidence, indent=2) + "\n")


def _parse_loopback_url(url: str) -> tuple[str, int, str]:
    parts = urlsplit(url)
    if parts.scheme != "http":
        raise AcceptanceError("only http:// loopback endpoints are supported (the pilot endpoint is plain HTTP on loopback)")
    if parts.hostname not in LOOPBACK_HOSTS:
        raise AcceptanceError("endpoint must be a loopback address (127.0.0.1, localhost or ::1)")
    if parts.port is None or not 1 <= parts.port <= 65535:
        raise AcceptanceError("endpoint port missing or out of range")
    return parts.hostname, parts.port, parts.path or "/mcp"


def _read_token(args: argparse.Namespace) -> str:
    if args.token_stdin:
        token = sys.stdin.readline().rstrip("\n")
    else:
        token = _read_token_file(args.token_file)
    if not token:
        raise AcceptanceError("no token provided")
    return token


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "ChronosGraph MCP acceptance client (synthetic only; loopback only). "
            "All file paths must resolve within the current working directory."
        )
    )
    parser.add_argument("--url", required=True, help="e.g. http://127.0.0.1:8765/mcp")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--token-file", type=Path, help="path to the token file (a 0600 regular file owned by the invoking user)")
    group.add_argument("--token-stdin", action="store_true", help="read the token from stdin, one line")
    parser.add_argument("--project", default="eternal-synthetic", help="restricted to the synthetic pilot project")
    parser.add_argument("--protocol", default=PROTOCOL_DEFAULT, choices=SUPPORTED_PROTOCOLS)
    parser.add_argument("--evidence-dir", type=Path, default=None)
    write_group = parser.add_mutually_exclusive_group()
    write_group.add_argument(
        "--allow-write",
        action="store_true",
        help="grant one memory_save on the credential project (requires --evidence-dir)",
    )
    write_group.add_argument("--resume-marker", default=None, help="verify a previously saved marker instead of saving (search-only)")
    parser.add_argument("--expected-memory-id", default=None, help="search result must match this memory id (resume verification)")
    parser.add_argument("--logs-file", type=Path, default=None, help="retained container logs checked for token/marker leakage (T13)")
    probe_group = parser.add_mutually_exclusive_group()
    probe_group.add_argument(
        "--probe-file",
        type=Path,
        default=None,
        help="{query,project,top_k} JSON; minimal initialize+search, JSON result on stdout",
    )
    probe_group.add_argument(
        "--probe-stdin",
        action="store_true",
        help="token is the first stdin line and the probe JSON the remainder; JSON result on stdout",
    )
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP timeout in seconds (finite and positive)")
    args = parser.parse_args(argv)

    try:
        args.token_file = _check_path_arg("--token-file", args.token_file)
        args.evidence_dir = _check_path_arg("--evidence-dir", args.evidence_dir)
        args.logs_file = _check_path_arg("--logs-file", args.logs_file)
        args.probe_file = _check_path_arg("--probe-file", args.probe_file)
        if args.probe_file is not None or args.probe_stdin:
            if args.allow_write or args.resume_marker or args.evidence_dir is not None:
                raise AcceptanceError("probe mode is read-only; --allow-write, --resume-marker and --evidence-dir do not apply")
        endpoint = _parse_loopback_url(args.url)
        token = _read_token(args)
        if args.project not in ALLOWED_PROJECTS:
            raise AcceptanceError(
                f"project {args.project!r} is out of scope; acceptance is restricted to the synthetic pilot project "
                f"({', '.join(sorted(ALLOWED_PROJECTS))})"
            )
        for value in (args.resume_marker, args.expected_memory_id):
            if isinstance(value, str) and value != value.strip():
                raise AcceptanceError("markers and memory ids must be provided without surrounding whitespace")
        if args.probe_file is not None or args.probe_stdin:
            if args.probe_stdin:
                probe_text = sys.stdin.read()
            else:
                try:
                    probe_text = args.probe_file.read_text(encoding="utf-8")
                except OSError as exc:
                    raise AcceptanceError(f"probe file unreadable: {type(exc).__name__}") from None
            probe = _parse_probe(probe_text)
            return run_probe(
                endpoint,
                token,
                protocol=args.protocol,
                query=probe["query"],
                project=str(probe.get("project") or args.project),
                top_k=int(probe.get("top_k", 10)),
                timeout=args.timeout,
            )
        code, evidence = run(
            endpoint,
            token,
            protocol=args.protocol,
            project=args.project,
            allow_write=args.allow_write,
            resume_marker=args.resume_marker,
            expected_memory_id=args.expected_memory_id,
            evidence_dir=args.evidence_dir,
            logs_file=args.logs_file,
            timeout=args.timeout,
        )
        for item in evidence["results"]:
            if item["status"] not in (PASS, SKIPPED, CONFIRMED):
                print(f'{item["id"]} {item["status"]} {item["name"]}: {item["detail"]}')
        return code
    except AcceptanceError as exc:
        print(f"REFUSED {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
