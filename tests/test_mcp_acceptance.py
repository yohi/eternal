"""Offline acceptance tests for scripts/acceptance/chronosgraph_mcp.py.

The mock server implements the pinned upstream contract (chronos-graph
v3.3.1, commit 6f9ed86f2b157e8cfb86287934b458a36624f26f): a JSON-RPC 2.0
response with the request id, save results shaped `{"saved": N, "results":
[...]}` (no id field), search results carrying `memory_id`, HTTP denial
paths and fixed tool-error codes. No live ChronosGraph service is
contacted and no real credential exists here.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

from helpers import REPO, TempDirTestCase

SCRIPT = REPO / "scripts" / "acceptance" / "chronosgraph_mcp.py"
PROTOCOL = "2025-11-25"
TEST_TOKEN = "cgr_" + ("7a" * 20)
PROJECT = "eternal-synthetic"
SAVE_HANG_SECONDS = 2.5  # longer than the client timeout used in the timeout test


class MockChronosHandler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:  # noqa: ANN002
        pass

    def handle_one_request(self, *args, **kwargs) -> None:  # noqa: ANN002, ANN003
        # The acceptance client closes sockets abruptly on timeout; silence the diagnostics.
        try:
            super().handle_one_request(*args, **kwargs)
        except (ConnectionResetError, BrokenPipeError, TimeoutError):
            self.close_connection = True

    def _deny(self, code: int) -> None:
        body = b"denied: invalid-json"
        if code == 401 and self.server.mcp_large_rejection:  # type: ignore[attr-defined]
            body = b"x" * 2_000_001
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ok(self, payload: dict | None, status: int = 200) -> None:
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path in ("/healthz", "/readyz"):
            if self.path == "/readyz":
                self.server.mcp_ready_requests += 1  # type: ignore[attr-defined]
                if self.server.mcp_ready_requests == 2 and self.server.mcp_final_ready_error:  # type: ignore[attr-defined]
                    self.close_connection = True
                    return
            self._ok({"status": "ok"})
        else:
            self._deny(404)

    def _save_response(self, request_id: int, mode: str) -> None:
        """Save responses exactly like the upstream contract (and failure modes for regressions)."""
        self.server.mcp_save_calls += 1  # type: ignore[attr-defined]
        if mode == "timeout":
            # Only the save hangs; other requests keep being served.
            threading.Event().wait(2.5)
            self._ok(None, status=200)  # never read by the already-timed-out client
            return
        self.server.mcp_saved_id = str(uuid.uuid4())  # type: ignore[attr-defined]
        self.server.mcp_saved_content = self.last_save_content  # type: ignore[attr-defined]
        self.server.mcp_save_contents.append(self.last_save_content)  # type: ignore[attr-defined]
        if mode == "inner_error_timeout":
            self._tool_error(request_id, "timeout")
        elif mode == "internal_error":
            self._tool_error(request_id, "internal_error")
        elif mode == "busy":
            self._tool_error(request_id, "busy")
        elif mode == "saved_zero":
            self._tool_result(request_id, {"saved": 0, "results": []})
        elif mode == "saved_two":
            self._tool_result(request_id, {"saved": 2, "results": ["a", "b"]})
        elif mode == "saved_bool":
            self._tool_result(request_id, {"saved": True, "results": ["a"]})
        elif mode == "missing_results":
            self._tool_result(request_id, {"saved": 1})
        elif mode == "bad_rpc":
            # JSON-RPC level failure: wrong jsonrpc version, unmatched id.
            self._ok({"jsonrpc": "1.0", "id": request_id + 41, "result": {}})
        elif mode == "id_mismatch":
            self._ok({"jsonrpc": "2.0", "id": request_id + 41, "result": {"content": []}})
        elif mode == "error_null":
            self._ok({
                "jsonrpc": "2.0",
                "id": request_id,
                "error": None,
                "result": {"content": [{"type": "text", "text": json.dumps({"saved": 1, "results": ["ok"]})}]},
            })
        else:
            # Upstream save results have no id field; `saved` and `results` only.
            self._tool_result(request_id, {"saved": 1, "results": ["<IngestionResult fixture>"]})

    def _tool_result(self, request_id: int, data: dict) -> None:
        self._ok({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"content": [{"type": "text", "text": json.dumps(data)}]},
        })

    def _tool_error(self, request_id: int, code: str) -> None:
        self._ok({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"isError": True, "content": [{"type": "text", "text": code}]},
        })

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/mcp":
            self._deny(404)
            return
        if self.headers.get("Host") != self.server.mcp_expected_host:  # type: ignore[attr-defined]
            self._deny(421)
            return
        if self.headers.get("Origin"):
            self._deny(403)
            return
        auth = self.headers.get("Authorization", "")
        if not auth or auth.removeprefix("Bearer ").strip() != TEST_TOKEN:
            self._deny(401)
            return
        if "mcp-session-id" in self.headers:
            self._deny(400)
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            request = json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            self._deny(400)
            return
        request_id = request.get("id")
        method = request.get("method")
        self.server.mcp_request_methods.append(method)  # type: ignore[attr-defined]
        if (
            method == self.server.mcp_fail_independent_method  # type: ignore[attr-defined]
            and self.server.mcp_request_methods.count(method)
            == self.server.mcp_fail_independent_occurrence  # type: ignore[attr-defined]
        ):
            self.close_connection = True
            return
        if method == "initialize":
            self._ok({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": self.server.mcp_protocol,  # type: ignore[attr-defined]
                    "serverInfo": {"name": "mock", "version": "0"},
                },
            })
        elif method == "notifications/initialized":
            self._ok(None, status=202)
        elif method == "tools/list":
            if self.server.mcp_gate_fail:  # type: ignore[attr-defined]
                self._ok({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32603, "message": "internal"}})
            else:
                # the real tools/list result carries the tool list directly
                self._ok({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"tools": self.server.mcp_tools},  # type: ignore[attr-defined]
                })
        elif method == "tools/call" and isinstance(request.get("params"), dict):
            name = request["params"].get("name")
            arguments = request["params"].get("arguments") or {}
            if name == "memory_save":
                self.last_save_content = arguments.get("content", "")
                logs_file = self.server.mcp_logs_file_to_delete  # type: ignore[attr-defined]
                if logs_file is not None:
                    logs_file.unlink()
                self._save_response(request_id, self.server.mcp_save_mode)  # type: ignore[attr-defined]
            elif name == "memory_search":
                self.server.mcp_search_arguments.append(arguments)  # type: ignore[attr-defined]
                if arguments.get("project") != PROJECT:
                    self._tool_error(request_id, "project_not_authorized")
                    return
                mode = self.server.mcp_search_mode  # type: ignore[attr-defined]
                saved_id = self.server.mcp_saved_id  # type: ignore[attr-defined]
                saved_content = self.server.mcp_saved_content  # type: ignore[attr-defined]
                query = arguments.get("query", "")
                if mode == "malformed_json":
                    body = b"{"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if saved_content and query in saved_content:
                    items = [{"memory_id": saved_id, "content": saved_content}]
                else:
                    items = []
                if mode == "always_match":
                    items = [{"memory_id": "aa" * 8, "content": query}]
                elif mode == "empty":
                    items = []
                elif mode == "duplicates_same_id" and items:
                    items = [items[0], items[0]]
                elif mode == "duplicates_distinct_ids" and items:
                    items = [{"memory_id": "bb" * 8, "content": query}, {"memory_id": "cc" * 8, "content": query}]
                elif mode == "no_memory_id" and items:
                    items = [{"content": query}]
                self._tool_result(request_id, {"results": items, "total_count": len(items)})
            else:
                self._tool_error(request_id, "unknown_tool")
        else:
            self._ok({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Invalid request"}})


def run_script(
    *args: str,
    stdin: str | None = None,
    timeout: float = 60.0,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess:
    if cwd is None:
        for flag in ("--token-file", "--evidence-dir", "--logs-file", "--probe-file"):
            if flag in args:
                candidate = Path(args[args.index(flag) + 1])
                cwd = candidate if candidate.is_dir() else candidate.parent
                break
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=cwd,
    )


class MockServer:
    def __init__(
        self,
        *,
        save_mode: str = "ok",
        search_mode: str = "default",
        timeout_saves: bool = False,
        gate_fail: bool = False,
    ) -> None:
        self.save_mode = "timeout" if timeout_saves else save_mode
        self.search_mode = search_mode
        self.gate_fail = gate_fail
        self.server: ThreadingHTTPServer | None = None
        self.port: int | None = None

    def __enter__(self) -> MockServer:
        server = ThreadingHTTPServer(("127.0.0.1", 0), MockChronosHandler)
        server.mcp_saved_id = ""
        server.mcp_saved_content = ""
        server.mcp_save_calls = 0
        server.mcp_save_contents = []
        server.mcp_save_mode = self.save_mode
        server.mcp_search_mode = self.search_mode
        server.mcp_search_arguments = []
        server.mcp_protocol = PROTOCOL
        server.mcp_tools = [{"name": "memory_save"}, {"name": "memory_search"}]
        server.mcp_request_methods = []
        server.mcp_fail_independent_method = None
        server.mcp_fail_independent_occurrence = 0
        server.mcp_ready_requests = 0
        server.mcp_final_ready_error = False
        server.mcp_logs_file_to_delete = None
        server.mcp_large_rejection = False
        server.mcp_gate_fail = self.gate_fail
        server.mcp_expected_host = f"127.0.0.1:{server.server_address[1]}"
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.thread.start()
        self.server = server
        self.port = server.server_address[1]
        return self

    def __exit__(self, *exc) -> None:
        assert self.server is not None
        self.server.shutdown()
        self.server.server_close()


def _url(port: int) -> str:
    return f"http://127.0.0.1:{port}/mcp"


def _write_run(mock_server: MockServer, tmp, *, directory: str = "d4-write", extra: list[str] | None = None, token: str = TEST_TOKEN):
    evidence_dir = tmp / directory
    result = run_script(
        "--url", _url(mock_server.port),
        "--token-stdin",
        "--allow-write",
        "--evidence-dir", str(evidence_dir),
        *(extra or []),
        stdin=token + "\n",
    )
    return result, evidence_dir


PROBE_PAYLOAD = {"query": "eternal-synthetic marker probe", "project": PROJECT, "top_k": 10}


class MCPAcceptanceTests(TempDirTestCase):
    def test_read_only_suite_passes_and_writes_evidence(self) -> None:
        with MockServer() as mock_server:
            evidence_dir = self.tmp / "d4-results"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(
                payload["endpoint"],
                {"host": "127.0.0.1", "port": mock_server.port, "path": "/mcp"},
            )
            status = {item["id"]: item["status"] for item in payload["results"]}
            for test_id in ("T01", "T02", "T03", "T04", "T05", "T06", "T06b", "T07", "T08", "T09", "T12"):
                self.assertEqual(status[test_id], "PASS", test_id)
            self.assertEqual(status["T11"], "SKIPPED")
            self.assertEqual(status["T13"], "SKIPPED")
            self.assertNotIn(TEST_TOKEN, (evidence_dir / "result.json").read_text(encoding="utf-8"))
            # evidence dir 0700, evidence file 0600
            self.assertEqual(os.stat(evidence_dir).st_mode & 0o777, 0o700)
            self.assertEqual(os.stat(evidence_dir / "result.json").st_mode & 0o777, 0o600)

    def test_oversized_non_json_rejection_is_classified_by_http_status(self) -> None:
        with MockServer() as mock_server:
            mock_server.server.mcp_large_rejection = True
            evidence_dir = self.tmp / "oversized-rejection"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )

        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        evidence = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
        statuses = {item["id"]: item["status"] for item in evidence["results"]}
        self.assertEqual(statuses["T02"], "PASS")
        self.assertEqual(statuses["T03"], "PASS")

    def test_initialization_does_not_record_unsupported_protocol(self) -> None:
        unsupported = "untrusted-server-value"
        with MockServer() as mock_server:
            mock_server.server.mcp_protocol = unsupported
            evidence_dir = self.tmp / "unsupported-protocol"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )

        evidence_text = (evidence_dir / "result.json").read_text(encoding="utf-8")
        self.assertEqual(result.returncode, 1)
        self.assertIsNone(json.loads(evidence_text)["protocol_negotiated"])
        self.assertNotIn(unsupported, result.stdout + evidence_text)

    def test_unexpected_tool_names_are_redacted_from_diagnostics(self) -> None:
        unexpected_name = "untrusted-tool-name"
        with MockServer() as mock_server:
            mock_server.server.mcp_tools.append({"name": unexpected_name})
            evidence_dir = self.tmp / "unexpected-tool"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )

        evidence_text = (evidence_dir / "result.json").read_text(encoding="utf-8")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn(unexpected_name, result.stdout + evidence_text)

    def test_final_readiness_exception_is_recorded_and_evidence_is_finalized(self) -> None:
        marker = "eternal-synthetic marker final readiness"
        with MockServer() as mock_server:
            mock_server.server.mcp_saved_id = "f" * 8
            mock_server.server.mcp_saved_content = marker
            mock_server.server.mcp_final_ready_error = True
            evidence_dir = self.tmp / "final-readiness-error"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--resume-marker", marker,
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )

        self.assertEqual(result.returncode, 1)
        evidence = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
        statuses = {item["id"]: item["status"] for item in evidence["results"]}
        self.assertEqual(statuses["T11"], "PASS")
        self.assertEqual(statuses["T12"], "FAIL")
        self.assertTrue(evidence["finished_at"])

    def test_logs_file_that_disappears_after_preflight_fails_t13_and_finalizes(self) -> None:
        logs_file = self.tmp / "retained.log"
        logs_file.write_text("safe logs", encoding="utf-8")
        with MockServer() as mock_server:
            mock_server.server.mcp_logs_file_to_delete = logs_file
            evidence_dir = self.tmp / "logs-race"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--allow-write",
                "--evidence-dir", str(evidence_dir),
                "--logs-file", str(logs_file),
                stdin=TEST_TOKEN + "\n",
            )

        self.assertEqual(result.returncode, 1)
        evidence = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
        statuses = {item["id"]: item["status"] for item in evidence["results"]}
        self.assertEqual(statuses["T11"], "PASS")
        self.assertEqual(statuses["T13"], "FAIL")
        self.assertIn("FileNotFoundError", next(item["detail"] for item in evidence["results"] if item["id"] == "T13"))
        self.assertTrue(evidence["finished_at"])

    def test_unreadable_logs_file_blocks_save_before_write_consent(self) -> None:
        with MockServer() as mock_server:
            evidence_dir = self.tmp / "missing-logs"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--allow-write",
                "--evidence-dir", str(evidence_dir),
                "--logs-file", str(self.tmp / "missing.log"),
                stdin=TEST_TOKEN + "\n",
            )

        self.assertEqual(result.returncode, 2)
        self.assertIn("REFUSED", result.stderr)
        self.assertEqual(mock_server.server.mcp_save_calls, 0)

    def test_write_run_saves_exactly_once_and_second_client_full_handshake(self) -> None:
        with MockServer() as mock_server:
            result, evidence_dir = _write_run(mock_server, self.tmp)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertTrue(payload["saved"])
            self.assertEqual(payload["save_outcome"], "CONFIRMED")
            self.assertTrue(payload["marker"].startswith("eternal-synthetic marker "))
            # memory_id is recorded from the independent client's search, never from the save response.
            self.assertTrue(payload["memory_id"])
            self.assertEqual(payload["memory_id"], mock_server.server.mcp_saved_id)
            status = {item["id"]: item["status"] for item in payload["results"]}
            self.assertEqual(status["T10a"], "PASS")
            self.assertEqual(status["T10"], "CONFIRMED")
            self.assertEqual(status["T11a"], "PASS")
            self.assertEqual(status["T11b"], "PASS")
            self.assertEqual(status["T11"], "PASS")
            self.assertEqual(mock_server.server.mcp_save_contents, [payload["marker"]])
            self.assertNotIn(TEST_TOKEN, (evidence_dir / "result.json").read_text(encoding="utf-8"))

    def test_save_timeout_is_unknown_outcome_without_retry(self) -> None:
        with MockServer(timeout_saves=True) as mock_server:
            result, evidence_dir = _write_run(mock_server, self.tmp, directory="d4-timeout", extra=["--timeout", "0.5"])
            self.assertEqual(result.returncode, 4, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["save_outcome"], "UNKNOWN_OUTCOME")
            t10 = next(item for item in payload["results"] if item["id"] == "T10")
            self.assertEqual(t10["status"], "UNKNOWN_OUTCOME")
            self.assertTrue(payload["marker"])
            # Exactly one save attempt: the timed-out save is never retried.
            self.assertEqual(mock_server.server.mcp_save_calls, 1)
        # Give the hung handler thread time to finish so its answer cannot leak into another test.
        time.sleep(2.7)

    def test_tool_error_without_non_write_guarantee_is_unknown_outcome(self) -> None:
        with MockServer(save_mode="inner_error_timeout") as mock_server:
            result, evidence_dir = _write_run(mock_server, self.tmp, directory="d4-unknown-timeout")
            self.assertEqual(result.returncode, 4, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["save_outcome"], "UNKNOWN_OUTCOME")
            # no retry after an unknown outcome
            self.assertEqual(mock_server.server.mcp_save_calls, 1)

    def test_internal_error_is_unknown_outcome(self) -> None:
        with MockServer(save_mode="internal_error") as mock_server:
            result, evidence_dir = _write_run(mock_server, self.tmp, directory="d4-unknown-internal")
            self.assertEqual(result.returncode, 4)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["save_outcome"], "UNKNOWN_OUTCOME")
            t10 = next(item for item in payload["results"] if item["id"] == "T10")
            self.assertEqual(t10["status"], "UNKNOWN_OUTCOME")

    def test_busy_tool_error_is_rejected_and_not_retried(self) -> None:
        with MockServer(save_mode="busy") as mock_server:
            result, evidence_dir = _write_run(mock_server, self.tmp, directory="d4-rejected")
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["save_outcome"], "REJECTED")
            self.assertFalse(payload["saved"])
            t10 = next(item for item in payload["results"] if item["id"] == "T10")
            self.assertEqual(t10["status"], "REJECTED")
            self.assertEqual(mock_server.server.mcp_save_calls, 1)
            # evidence still records the marker only, never server text
            self.assertNotIn("busy:", result.stdout)

    def test_unclear_save_response_is_unknown_outcome(self) -> None:
        for mode in ("saved_zero", "saved_two", "saved_bool", "missing_results"):
            with self.subTest(mode=mode), MockServer(save_mode=mode) as mock_server:
                result, evidence_dir = _write_run(mock_server, self.tmp, directory=f"d4-unclear-{mode}")
                self.assertEqual(result.returncode, 4)
                payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
                self.assertEqual(payload["save_outcome"], "UNKNOWN_OUTCOME")

    def test_bad_jsonrpc_response_is_unknown_outcome(self) -> None:
        for mode in ("bad_rpc", "id_mismatch", "error_null"):
            with self.subTest(mode=mode), MockServer(save_mode=mode) as mock_server:
                result, evidence_dir = _write_run(mock_server, self.tmp, directory=f"d4-protocol-{mode}")
                self.assertEqual(result.returncode, 4)
                payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
                self.assertEqual(payload["save_outcome"], "UNKNOWN_OUTCOME")
                t10 = next(item for item in payload["results"] if item["id"] == "T10")
                self.assertEqual(t10["status"], "UNKNOWN_OUTCOME")
                self.assertEqual(mock_server.server.mcp_save_calls, 1)

    def test_duplicate_marker_blocks_save(self) -> None:
        with MockServer(search_mode="always_match") as mock_server:
            result, evidence_dir = _write_run(mock_server, self.tmp, directory="d4-duplicate")
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            t10a = next(item for item in payload["results"] if item["id"] == "T10a")
            self.assertEqual(t10a["status"], "NOT_ATTEMPTED")
            self.assertEqual(payload["save_outcome"], "NOT_ATTEMPTED")
            self.assertFalse(payload["saved"])
            self.assertIsNone(payload["memory_id"])
            # the duplicate check is search-only: the save never ran
            self.assertEqual(mock_server.server.mcp_save_calls, 0)
            # the marker was persisted to evidence before the check
            self.assertTrue(payload["marker"])

    def test_failed_gates_block_save(self) -> None:
        with MockServer(gate_fail=True) as mock_server:
            result, evidence_dir = _write_run(mock_server, self.tmp, directory="d4-gates")
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            status = {item["id"]: item["status"] for item in payload["results"]}
            self.assertEqual(status["T08"], "FAIL")
            self.assertEqual(status["T10"], "NOT_ATTEMPTED")
            self.assertEqual(status["T11"], "SKIPPED")
            self.assertEqual(payload["save_outcome"], "NOT_ATTEMPTED")
            self.assertEqual(mock_server.server.mcp_save_calls, 0)
            self.assertIsNone(payload["marker"])  # no marker persisted when nothing is attempted

    def test_search_mismatch_outcomes_fail(self) -> None:
        cases = {
            "empty": "exact_matches=0",
            "no_memory_id": "ids=0",
            "duplicates_same_id": "exact_matches=2",
            "duplicates_distinct_ids": "ids=2",
        }
        for mode, detail in cases.items():
            with self.subTest(mode=mode), MockServer(search_mode=mode) as mock_server:
                mock_server.server.mcp_saved_content = PROBE_PAYLOAD["query"]  # type: ignore[attr-defined]
                result, evidence_dir = _write_run(mock_server, self.tmp, directory=f"d4-search-{mode}")
                self.assertEqual(result.returncode, 1)
                payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
                t11 = next(item for item in payload["results"] if item["id"] == "T11")
                self.assertEqual(t11["status"], "FAIL")
                self.assertIn(detail, t11["detail"])
                self.assertIsNone(payload["memory_id"])

    def test_out_of_scope_project_refused_at_cli(self) -> None:
        with MockServer() as mock_server:
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--project", "eternal-prod",
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("REFUSED", result.stderr)
            # refused before any HTTP request reaches the service (no T-check output)
            self.assertEqual(result.stdout.strip(), "")

    def test_allow_write_and_resume_marker_mutually_exclusive(self) -> None:
        result = run_script(
            "--url", _url(9),
            "--token-stdin",
            "--allow-write",
            "--resume-marker", "eternal-synthetic marker x",
            "--evidence-dir", str(self.tmp / "d5-conflict"),
            stdin=TEST_TOKEN + "\n",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)

    def test_token_file_must_be_regular_0600_owned(self) -> None:
        with MockServer() as mock_server:
            token_file = self.tmp / "token"
            token_file.write_text(TEST_TOKEN, encoding="utf-8")
            token_file.chmod(0o644)
            result = run_script(
                "--url", _url(mock_server.port), "--token-file", str(token_file),
                "--evidence-dir", str(self.tmp / "d6-mode"),
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("0600", result.stderr)

            link = self.tmp / "token-link"
            link.symlink_to(token_file)
            token_file.chmod(0o600)
            result = run_script(
                "--url", _url(mock_server.port), "--token-file", str(link),
                "--evidence-dir", str(self.tmp / "d6-symlink"),
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("regular file", result.stderr)

            result = run_script(
                "--url", _url(mock_server.port), "--token-file", str(token_file),
                "--evidence-dir", str(self.tmp / "d6-ok"),
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_token_reader_validates_and_reads_the_same_open_file_descriptor(self) -> None:
        reader = runpy.run_path(str(SCRIPT))["_read_token_file"]
        token_file = self.tmp / "token-race"
        replacement = self.tmp / "replacement-token"
        token_file.write_text(TEST_TOKEN, encoding="utf-8")
        token_file.chmod(0o600)
        replacement.write_text("cgr_" + ("ab" * 20), encoding="utf-8")
        replacement.chmod(0o600)
        real_open = os.open
        real_fstat = os.fstat
        opened_fds: list[int] = []
        fstat_fds: list[int] = []

        def open_then_replace(path, flags, *args, **kwargs):
            fd = real_open(path, flags, *args, **kwargs)
            if Path(path) == token_file:
                opened_fds.append(fd)
                token_file.unlink()
                token_file.symlink_to(replacement)
            return fd

        def record_fstat(fd):
            fstat_fds.append(fd)
            return real_fstat(fd)

        try:
            with patch("os.open", side_effect=open_then_replace), patch("os.fstat", side_effect=record_fstat):
                token = reader(token_file)
        finally:
            if token_file.is_symlink():
                token_file.unlink()

        self.assertEqual(token, TEST_TOKEN)
        self.assertEqual(len(opened_fds), 1)
        self.assertIn(opened_fds[0], fstat_fds)

    def test_token_file_outside_working_directory_is_refused(self) -> None:
        with MockServer() as mock_server:
            work = self.tmp / "work"
            outside = self.tmp / "outside"
            work.mkdir()
            outside.mkdir()
            token_file = outside / "token"
            token_file.write_text(TEST_TOKEN, encoding="utf-8")
            token_file.chmod(0o600)
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-file", str(token_file),
                cwd=work,
            )

        self.assertEqual(result.returncode, 2)
        self.assertIn("working directory", result.stderr)

    def test_invalid_timeouts_refused(self) -> None:
        for value in ("0", "-1", "inf", "nan"):
            with self.subTest(timeout=value):
                result = run_script(
                    "--url", "http://127.0.0.1:9/mcp",
                    "--token-stdin",
                    "--timeout", value,
                    stdin=TEST_TOKEN + "\n",
                )
                self.assertEqual(result.returncode, 2)
                self.assertIn("REFUSED", result.stderr)

    def test_existing_evidence_directory_refused(self) -> None:
        with MockServer() as mock_server:
            evidence_dir = self.tmp / "d4-existing"
            evidence_dir.mkdir()
            (evidence_dir / "keep.json").write_text("{}", encoding="utf-8")
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--allow-write",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("REFUSED", result.stderr)
            self.assertTrue((evidence_dir / "keep.json").exists())
            # the previous evidence is never overwritten or extended
            self.assertEqual((evidence_dir / "keep.json").read_text(encoding="utf-8"), "{}")

    def test_write_requires_evidence_directory(self) -> None:
        with MockServer() as mock_server:
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--allow-write",
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("REFUSED", result.stderr)

    def test_non_loopback_endpoint_refused(self) -> None:
        result = run_script("--url", "http://192.0.2.1:8765/mcp", "--token-stdin", stdin=TEST_TOKEN + "\n")
        self.assertEqual(result.returncode, 2)
        self.assertIn("REFUSED", result.stderr)

    def test_resume_marker_verifies_state_without_writing(self) -> None:
        with MockServer() as mock_server:
            mock_server.server.mcp_saved_id = "f" * 8  # type: ignore[attr-defined]
            mock_server.server.mcp_saved_content = "eternal-synthetic marker resumecheck"  # type: ignore[attr-defined]
            evidence_dir = self.tmp / "d4-resume"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--resume-marker", "eternal-synthetic marker resumecheck",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            status = {item["id"]: item["status"] for item in payload["results"]}
            self.assertEqual(status["T11a"], "PASS")
            self.assertEqual(status["T11b"], "PASS")
            self.assertEqual(status["T11"], "PASS")
            self.assertEqual(payload["memory_id"], "f" * 8)
            self.assertFalse(payload["saved"])
            self.assertEqual(mock_server.server.mcp_save_calls, 0)

    def test_resume_expected_memory_id_mismatch_fails(self) -> None:
        with MockServer() as mock_server:
            mock_server.server.mcp_saved_id = "f" * 8  # type: ignore[attr-defined]
            mock_server.server.mcp_saved_content = "eternal-synthetic marker resumecheck"  # type: ignore[attr-defined]
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--resume-marker", "eternal-synthetic marker resumecheck",
                "--expected-memory-id", "0" * 8,
                "--evidence-dir", str(self.tmp / "d4-resume-bad-id"),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("T11", result.stdout)
            payload = json.loads((self.tmp / "d4-resume-bad-id" / "result.json").read_text(encoding="utf-8"))
            t11 = next(item for item in payload["results"] if item["id"] == "T11")
            self.assertEqual(t11["status"], "FAIL")
            self.assertIn("id_match=False", t11["detail"])
            self.assertIsNone(payload["memory_id"])

    def test_independent_search_exception_keeps_completed_handshake_results_once(self) -> None:
        marker = "eternal-synthetic marker transport failure"
        with MockServer(search_mode="malformed_json") as mock_server:
            mock_server.server.mcp_saved_id = "f" * 8
            mock_server.server.mcp_saved_content = marker
            evidence_dir = self.tmp / "d4-independent-exception"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--resume-marker", marker,
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )

        self.assertEqual(result.returncode, 1)
        payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
        statuses = {
            test_id: [item["status"] for item in payload["results"] if item["id"] == test_id]
            for test_id in ("T11a", "T11b", "T11")
        }
        self.assertEqual(statuses, {"T11a": ["PASS"], "T11b": ["PASS"], "T11": ["FAIL"]})

    def test_independent_handshake_exceptions_skip_unattempted_search(self) -> None:
        cases = {
            "initialize": {"T11a": ["FAIL"], "T11b": ["SKIPPED"], "T11": ["SKIPPED"]},
            "notifications/initialized": {"T11a": ["PASS"], "T11b": ["FAIL"], "T11": ["SKIPPED"]},
        }
        marker = "eternal-synthetic marker handshake failure"
        for method, expected in cases.items():
            with self.subTest(method=method), MockServer() as mock_server:
                mock_server.server.mcp_fail_independent_method = method
                mock_server.server.mcp_fail_independent_occurrence = 3 if method == "initialize" else 2
                evidence_dir = self.tmp / f"d4-independent-{method.replace('/', '-')}"
                result = run_script(
                    "--url", _url(mock_server.port),
                    "--token-stdin",
                    "--resume-marker", marker,
                    "--evidence-dir", str(evidence_dir),
                    stdin=TEST_TOKEN + "\n",
                )

            self.assertEqual(result.returncode, 1)
            self.assertTrue((evidence_dir / "result.json").exists(), result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            statuses = {
                test_id: [item["status"] for item in payload["results"] if item["id"] == test_id]
                for test_id in ("T11a", "T11b", "T11")
            }
            self.assertEqual(statuses, expected)
            self.assertNotIn(
                marker,
                [arguments["query"] for arguments in mock_server.server.mcp_search_arguments],
            )

    def test_wrong_token_ends_in_failure(self) -> None:
        with MockServer() as mock_server:
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                stdin=TEST_TOKEN.replace("7a", "8b") + "\n",
            )
            self.assertEqual(result.returncode, 1)

    def test_logs_leak_detected(self) -> None:
        with MockServer() as mock_server:
            logs = self.tmp / "logs.txt"
            logs.write_text("some audit line\ntoken=" + TEST_TOKEN + "\n", encoding="utf-8")
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--logs-file", str(logs),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("leaked=token", result.stdout)

    def test_probe_mode_outputs_json_with_memory_id(self) -> None:
        with MockServer() as mock_server:
            marker = "eternal-synthetic marker probe"
            mock_server.server.mcp_saved_id = "a" * 8  # type: ignore[attr-defined]
            mock_server.server.mcp_saved_content = marker  # type: ignore[attr-defined]
            probe_file = self.tmp / "probe.json"
            probe_file.write_text(json.dumps(PROBE_PAYLOAD), encoding="utf-8")
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--probe-file", str(probe_file),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            probe = json.loads(result.stdout)
            self.assertTrue(probe["initialized"])
            self.assertEqual(probe["search"]["results"][0]["memory_id"], "a" * 8)
            self.assertTrue(probe["search"]["results"][0]["exact"])
            self.assertNotIn('"id":', result.stdout)

    def test_probe_mode_is_read_only_and_accepts_the_real_argparse_contract(self) -> None:
        # F-102: the in-container invocation is `--token-stdin --probe-stdin`.
        result = run_script(
            "--url", "http://127.0.0.1:9/mcp",
            "--token-stdin",
            "--probe-stdin",
            stdin=f"{TEST_TOKEN}\n{json.dumps(PROBE_PAYLOAD)}\n",
        )
        # the argparse contract is accepted (connection refused is not a CLI refusal)
        self.assertEqual(result.returncode, 1)
        probe = json.loads(result.stdout.strip().splitlines()[-1])
        self.assertIn("error", probe["search"])

    def test_probe_rejects_project_with_invalid_type(self) -> None:
        with MockServer() as mock_server:
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--probe-stdin",
                stdin=TEST_TOKEN + "\n" + json.dumps({"query": "probe", "project": []}) + "\n",
            )

        self.assertEqual(result.returncode, 2)
        self.assertIn("REFUSED", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_probe_rejects_top_k_with_invalid_type(self) -> None:
        for top_k in ("10", True, []):
            with self.subTest(top_k=top_k), MockServer() as mock_server:
                result = run_script(
                    "--url", _url(mock_server.port),
                    "--token-stdin",
                    "--probe-stdin",
                    stdin=TEST_TOKEN + "\n" + json.dumps({"query": "probe", "top_k": top_k}) + "\n",
                )

                self.assertEqual(result.returncode, 2)
                self.assertIn("REFUSED", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(mock_server.server.mcp_search_arguments, [])

    def test_probe_project_null_and_omitted_top_k_keep_defaults(self) -> None:
        for project in (None, "omitted"):
            with self.subTest(project=project), MockServer() as mock_server:
                probe = {"query": "probe"}
                if project != "omitted":
                    probe["project"] = project
                result = run_script(
                    "--url", _url(mock_server.port),
                    "--token-stdin",
                    "--probe-stdin",
                    stdin=TEST_TOKEN + "\n" + json.dumps(probe) + "\n",
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(
                    mock_server.server.mcp_search_arguments,
                    [{"query": "probe", "project": PROJECT, "top_k": 10}],
                )

    def test_probe_stops_after_unsupported_initialize_protocol(self) -> None:
        with MockServer() as mock_server:
            mock_server.server.mcp_protocol = "unsupported-server-value"
            result = run_script(
                "--url", _url(mock_server.port),
                "--token-stdin",
                "--probe-stdin",
                stdin=TEST_TOKEN + "\n" + json.dumps({"query": "probe"}) + "\n",
            )

        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout)
        self.assertFalse(payload["initialized"])
        self.assertEqual(payload["status"], 200)
        self.assertEqual(mock_server.server.mcp_request_methods, ["initialize"])
        # without --token-stdin (or --token-file) the invocation is refused by argparse
        result = run_script(
            "--url", "http://127.0.0.1:9/mcp",
            "--probe-stdin",
            stdin=f"{TEST_TOKEN}\n{json.dumps(PROBE_PAYLOAD)}\n",
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage:", result.stderr)


if __name__ == "__main__":
    unittest.main()
