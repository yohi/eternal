#!/usr/bin/env python3
"""ChronosGraph MCP acceptance client (Local Pilot D-4 reuse).

Runbook: docs/operations/chronos-graph.md. Upstream contract:
https://github.com/yohi/chronos-graph/blob/v3.3.1/docs/remote-mcp.md

Safety rules implemented by this script (see the runbook section
"Local pilot tooling"):

- stdlib-only; talks to the loopback HTTP endpoint of the admitted service;
- the Bearer token is read from a protected file or stdin, never from argv,
  logs, stored payloads or evidence files;
- writes happen only for the project the credential is bound to and only
  once per run with ``--allow-write`` plus an ``--evidence-dir``; the marker
  and the run state are recorded in the evidence file *before* the save is
  attempted;
- a timed-out or interrupted save is recorded as an unknown outcome and is
  never retried; resume verifies state by searching for the marker
  (--resume-marker, optionally --expected-memory-id);
- evidence goes into a fresh directory; an existing non-empty evidence
  directory is refused (never overwritten; recovery runbook section 11);
- responses are size-capped; only bounded extracts (memory id, match counts,
  exact-match flags) are kept; embeddings and full payloads are not printed;
- this script never touches Docker, the live database, credentials or
  admission records.

Modes:
- default: read-only acceptance (health, denial paths, initialize, stateless,
  tool set, cross-project denial, final health, optional log scan);
- ``--allow-write``: adds one ``memory_save`` and an independent-client
  exact-match search (T10/T11);
- ``--resume-marker``: search-only verification of a previously saved marker;
- ``--probe-file``: minimal initialize + search used by the isolated restore
  acceptance; prints one machine-readable JSON object to stdout.
"""

from __future__ import annotations

import argparse
import http.client
import json
import secrets
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

PROTOCOL_DEFAULT = "2025-11-25"
SUPPORTED_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26")
EXPECTED_TOOLS = frozenset({"memory_save", "memory_search"})
OUT_OF_SCOPE_PROJECT = "eternal-synthetic-out-of-scope"
MAX_BODY_BYTES = 2_000_000
DEFAULT_TIMEOUT = 15.0
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

PASS = "PASS"
FAIL = "FAIL"
UNKNOWN = "UNKNOWN_OUTCOME"
SKIPPED = "SKIPPED"


class AcceptanceError(Exception):
    """Configuration or contract error; exit code 2."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class MCPClient:
    """Minimal stateless Streamable-HTTP MCP client (JSON responses)."""

    def __init__(self, host: str, port: int, path: str, token: str, protocol: str, timeout: float) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.token = token
        self.protocol = protocol if protocol in SUPPORTED_PROTOCOLS else PROTOCOL_DEFAULT
        self.timeout = timeout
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
        body_obj: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            body_obj["params"] = params
        if not notification:
            body_obj["id"] = self._next_id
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
            raw = response.read(MAX_BODY_BYTES + 1)
        except Exception:
            conn.close()
            raise
        if len(raw) > MAX_BODY_BYTES:
            conn.close()
            raise AcceptanceError("response body exceeds the configured cap; refusing to parse it")
        payload = _parse_payload(raw, response_headers.get("content-type", ""))
        conn.close()
        return status, payload, response_headers

    def close(self) -> None:  # kept for symmetry; connections are closed per request
        return None


def _parse_payload(raw: bytes, content_type: str) -> dict | list | None:
    text = raw.decode("utf-8", errors="replace")
    if "text/event-stream" in content_type:
        events = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        return json.loads(events[-1]) if events else None
    if not text.strip():
        return None
    return json.loads(text)


def _rpc_error(payload: dict | list | None) -> str:
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        return str(payload["error"])
    return "unexpected payload"


def _result_text(payload: dict | list | None) -> str:
    if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
        content = payload["result"].get("content")
        if isinstance(content, list) and content and isinstance(content[0], dict):
            text = content[0].get("text")
            return text if isinstance(text, str) else ""
    return ""


def _is_tool_error(payload: dict | list | None) -> bool:
    return isinstance(payload, dict) and isinstance(payload.get("result"), dict) and payload["result"].get("isError") is True


def _memory_id(text: str) -> str | None:
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(parsed, dict) and isinstance(parsed.get("id"), str) and parsed["id"]:
        return parsed["id"]
    return None


def _result_items(text: str) -> list:
    try:
        parsed = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    return parsed.get("results") if isinstance(parsed, dict) and isinstance(parsed.get("results"), list) else []


def _exact_matches(text: str, marker: str) -> int:
    return sum(1 for item in _result_items(text) if isinstance(item, dict) and item.get("content") == marker)


def _result_ids(text: str, marker: str) -> set[str]:
    return {
        item["id"]
        for item in _result_items(text)
        if isinstance(item, dict) and item.get("content") == marker and isinstance(item.get("id"), str)
    }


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
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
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
    checks: list[dict] = []
    marker = resume_marker if resume_marker else None
    saved = False
    memory_id: str | None = None

    evidence: dict = {
        "script": "chronosgraph_mcp.py",
        "endpoint": f"http://{endpoint[0]}:{endpoint[1]}{endpoint[2]}",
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
    if allow_write:
        if evidence_dir is None:
            raise AcceptanceError("--allow-write requires --evidence-dir (the marker must be recorded before saving)")
        if resume_marker:
            marker = resume_marker
        else:
            marker = f"eternal-synthetic marker {uuid_hex()}"
        evidence["marker"] = marker
        evidence["save_outcome"] = "pending"
        _write_evidence(evidence_dir, evidence)
    elif resume_marker:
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

    # T06 initialization
    status, payload, headers = client.request("initialize", _init_params(protocol))
    negotiated = ""
    if status == 200 and isinstance(payload, dict) and "error" not in payload and isinstance(payload.get("result"), dict):
        negotiated = str(payload["result"].get("protocolVersion", ""))
        _add(checks, "T06", "MCP initialization", negotiated in SUPPORTED_PROTOCOLS, f"negotiated={negotiated!r}")
        evidence["protocol_negotiated"] = negotiated
        if negotiated in SUPPORTED_PROTOCOLS:
            client.protocol = negotiated
    else:
        _add(checks, "T06", "MCP initialization", False, f"status={status} rpc_error={_rpc_error(payload)}")

    initialized_status, _, _ = client.request("notifications/initialized", None, notification=True)
    _add(checks, "T06b", "initialized notification acknowledged", initialized_status == 202, f"status={initialized_status}")

    # T07 stateless responses; no session id is issued
    status, payload, headers2 = client.request("initialize", _init_params(protocol))
    ok = (
        status == 200
        and isinstance(payload, dict)
        and "error" not in payload
        and "mcp-session-id" not in headers
        and "mcp-session-id" not in headers2
    )
    _add(checks, "T07", "stateless MCP responses", ok)

    # T08 exact tool set
    status, payload, _ = client.request("tools/list", {})
    tools: set[str | None] = set()
    if status == 200 and isinstance(payload, dict):
        items = (payload.get("result") or {}).get("tools", [])
        tools = {tool.get("name") for tool in items if isinstance(tool, dict)}
    _add(checks, "T08", "exact tool set", tools == EXPECTED_TOOLS, f"tools={sorted(tools)}" if tools != EXPECTED_TOOLS else "")

    # T09 cross-project access denied (read-only search on the out-of-scope project)
    status, payload, _ = client.request(
        "tools/call",
        {"name": "memory_search", "arguments": {"query": "residual probe", "project": OUT_OF_SCOPE_PROJECT, "top_k": 10}},
    )
    ok = status == 200 and _is_tool_error(payload) and "project_not_authorized" in _result_text(payload)
    _add(checks, "T09", "cross-project access rejected", ok, "" if ok else f"status={status} text={_result_text(payload)[:80]}")

    # T10 synthetic memory saved (exactly once; unknown outcome on timeout; never retried)
    if allow_write:
        assert marker is not None  # set in the --allow-write branch above
        save_args = {
            "content": marker,
            "source": "manual",
            "project": project,
            "tags": ["eternal-pilot", "synthetic"],
            "importance": 0.8,
        }
        outcome = "completed"
        try:
            save_status, save_payload, _ = client.request("tools/call", {"name": "memory_save", "arguments": save_args})
        except Exception as exc:  # noqa: BLE001 - timeout, connection reset
            _add(checks, "T10", "synthetic memory saved", False, f"exception: {type(exc).__name__}", status=UNKNOWN)
            evidence["save_outcome"] = UNKNOWN
            evidence["finished_at"] = _now()
            _write_evidence(evidence_dir, evidence)
            return 4, evidence
        memory_id = _memory_id(_result_text(save_payload))
        _add(checks, "T10", "synthetic memory saved", save_status == 200 and memory_id is not None, f"status={save_status}")
        if not (save_status == 200 and memory_id is not None):
            outcome = "failed"
        evidence["save_outcome"] = outcome
        evidence["memory_id"] = memory_id
        saved = memory_id is not None and save_status == 200
        _write_evidence(evidence_dir, evidence)

    # T11 independent client retrieves the exact memory (also the resume verification path)
    if saved or resume_marker:
        assert marker is not None
        second = MCPClient(host, port, path, token, client.protocol, timeout)
        try:
            status, payload, _ = second.request(
                "tools/call",
                {"name": "memory_search", "arguments": {"query": marker, "project": project, "top_k": 10}},
            )
        except Exception as exc:  # noqa: BLE001
            _add(checks, "T11", "independent client retrieved exact memory", False, f"exception: {type(exc).__name__}")
            status, payload = 0, None
        second.close()
        matches = _exact_matches(_result_text(payload), marker)
        ids = _result_ids(_result_text(payload), marker)
        id_ok = expected_memory_id is None or ids == {expected_memory_id}
        _add(
            checks,
            "T11",
            "independent client retrieved exact memory",
            status == 200 and matches == 1 and id_ok,
            f"exact_matches={matches} ids={len(ids)} id_match={id_ok}",
        )
        if matches == 1 and ids and expected_memory_id is None:
            evidence["memory_id"] = next(iter(ids))
    else:
        _add(checks, "T11", "independent client retrieved exact memory", True, "skipped (no save performed and no resume marker)", status=SKIPPED)

    # T12 final health
    ready = http_status(host, port, "/readyz", timeout)
    _add(checks, "T12", "final health and readiness", ready == 200, f"readyz={ready}" if ready != 200 else "")

    # T13 retained logs contain neither the token nor the complete marker
    if logs_file is not None:
        logs = logs_file.read_text(encoding="utf-8", errors="replace")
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
    if any(item["status"] == UNKNOWN for item in checks):
        return 4, evidence
    return 0, evidence


def _parse_probe(text: str) -> dict:
    try:
        probe = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AcceptanceError("probe payload is not valid JSON") from None
    if not isinstance(probe, dict) or not isinstance(probe.get("query"), str) or not probe["query"].strip():
        raise AcceptanceError("probe payload must contain a non-empty 'query'")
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
    """Minimal initialize + search used inside an isolated restore container."""
    if endpoint[0] not in LOOPBACK_HOSTS:
        raise AcceptanceError("endpoint must be a loopback address")
    host, port, path = endpoint
    client = MCPClient(host, port, path, token, protocol, timeout)
    out: dict[str, object] = {"endpoint": path, "initialized": False, "status": None, "search": None}
    try:
        status, payload, _ = client.request("initialize", _init_params(protocol))
        out["initialized"] = status == 200 and isinstance(payload, dict) and "error" not in payload
        if status == 200 and isinstance(payload, dict) and isinstance(payload.get("result"), dict):
            negotiated = str(payload["result"].get("protocolVersion", ""))
            if negotiated in SUPPORTED_PROTOCOLS:
                client.protocol = negotiated
        status, payload, _ = client.request(
            "tools/call",
            {"name": "memory_search", "arguments": {"query": query, "project": project, "top_k": top_k}},
        )
        out["status"] = status
        if status == 200 and not _is_tool_error(payload):
            out["search"] = {
                "results": [
                    {"id": item.get("id"), "exact": item.get("content") == query}
                    for item in _result_items(_result_text(payload))
                ]
            }
        else:
            out["search"] = {"error": _result_text(payload)[:80] or _rpc_error(payload)}
    except Exception as exc:  # noqa: BLE001
        out["search"] = {"error": f"{type(exc).__name__}"}
    print(json.dumps(out, ensure_ascii=True))
    return 0 if out["initialized"] and isinstance(out["search"], dict) and "results" in out["search"] else 1


def uuid_hex() -> str:
    return uuid.uuid4().hex


def _write_evidence(directory: Path, evidence: dict) -> None:
    (directory / "result.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")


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
        token = args.token_file.read_text(encoding="utf-8").strip()
    if not token:
        raise AcceptanceError("no token provided")
    return token


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ChronosGraph MCP acceptance client (synthetic only; loopback only).")
    parser.add_argument("--url", required=True, help="e.g. http://127.0.0.1:8765/mcp")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--token-file", type=Path, help="path to the token file (0600, owner-managed)")
    group.add_argument("--token-stdin", action="store_true", help="read the token from stdin, one line")
    parser.add_argument("--project", default="eternal-synthetic")
    parser.add_argument("--protocol", default=PROTOCOL_DEFAULT, choices=SUPPORTED_PROTOCOLS)
    parser.add_argument("--evidence-dir", type=Path, default=None)
    parser.add_argument("--allow-write", action="store_true", help="grant one memory_save on the credential project (requires --evidence-dir)")
    parser.add_argument("--resume-marker", default=None, help="verify a previously saved marker instead of saving")
    parser.add_argument("--expected-memory-id", default=None, help="search result must match this memory id (resume verification)")
    parser.add_argument("--logs-file", type=Path, default=None, help="retained container logs checked for token/marker leakage (T13)")
    probe_group = parser.add_mutually_exclusive_group()
    probe_group.add_argument("--probe-file", type=Path, default=None, help="{query,project,top_k} JSON; minimal initialize+search, JSON result on stdout")
    probe_group.add_argument("--probe-stdin", action="store_true", help="token is the first stdin line and the probe JSON the remainder; JSON result on stdout")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP timeout in seconds")
    args = parser.parse_args(argv)

    try:
        endpoint = _parse_loopback_url(args.url)
        token = _read_token(args)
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
        for value in (args.resume_marker, args.expected_memory_id):
            if isinstance(value, str) and value != value.strip():
                raise AcceptanceError("markers and memory ids must be provided without surrounding whitespace")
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
            if item["status"] != PASS:
                print(f'{item["id"]} {item["status"]} {item["name"]}: {item["detail"]}')
        return code
    except AcceptanceError as exc:
        print(f"REFUSED {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
