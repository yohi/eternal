"""Offline acceptance tests for scripts/acceptance/chronosgraph_mcp.py.

A local mock MCP server simulates the upstream contract (denial paths,
initialize, notifications, tools, save/search, stateless responses). No live
ChronosGraph service is contacted and no real credential exists here.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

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
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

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
            self._ok({"status": "ok"})
        else:
            self._deny(404)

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
        if method == "initialize":
            self._ok({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"protocolVersion": PROTOCOL, "serverInfo": {"name": "mock", "version": "0"}},
            })
        elif method == "notifications/initialized":
            self._ok(None, status=202)
        elif method == "tools/list":
            self._ok({
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {"tools": [{"name": "memory_save"}, {"name": "memory_search"}]},
            })
        elif method == "tools/call" and isinstance(request.get("params"), dict):
            name = request["params"].get("name")
            arguments = request["params"].get("arguments") or {}
            if name == "memory_save" and self.server.mcp_timeout_saves:  # type: ignore[attr-defined]
                # Only the save hangs; other requests keep being served.
                event = threading.Event()
                event.wait(SAVE_HANG_SECONDS)
                self._ok(None, status=200)  # never read by the already-timed-out client
                return
            if name == "memory_save":
                self.server.mcp_saved = {"id": str(uuid.uuid4()), "content": arguments.get("content", "")}  # type: ignore[attr-defined]
                self.server.mcp_save_calls += 1  # type: ignore[attr-defined]
                self.server.mcp_save_contents.append(arguments.get("content", ""))  # type: ignore[attr-defined]
                self._ok({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"content": [{"type": "text", "text": json.dumps(self.server.mcp_saved)}]},  # type: ignore[attr-defined]
                })
            elif name == "memory_search":
                if arguments.get("project") != PROJECT:
                    self._ok({
                        "jsonrpc": "2.0",
                        "id": request_id,
                        "result": {"isError": True, "content": [{"type": "text", "text": "project_not_authorized"}]},
                    })
                    return
                saved = self.server.mcp_saved  # type: ignore[attr-defined]
                results = []
                if saved and isinstance(arguments.get("query"), str) and arguments["query"] in saved.get("content", ""):
                    results.append({"id": saved["id"], "content": saved["content"]})
                self._ok({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"content": [{"type": "text", "text": json.dumps({"results": results})}]},
                })
            else:
                self._ok({
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"isError": True, "content": [{"type": "text", "text": "unknown_tool"}]},
                })
        else:
            self._ok({"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Invalid request"}})


def run_script(*args: str, stdin: str | None = None, timeout: float = 60.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


class MockServer:
    def __init__(self, *, timeout_saves: bool = False) -> None:
        self.timeout_saves = timeout_saves
        self.server: ThreadingHTTPServer | None = None
        self.port: int | None = None

    def __enter__(self) -> MockServer:
        server = ThreadingHTTPServer(("127.0.0.1", 0), MockChronosHandler)
        server.mcp_saved = {}
        server.mcp_save_calls = 0
        server.mcp_save_contents = []
        server.mcp_timeout_saves = self.timeout_saves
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


class MCPAcceptanceTests(TempDirTestCase):
    def test_read_only_suite_passes_and_writes_evidence(self) -> None:
        with MockServer() as mock_server:
            evidence_dir = self.tmp / "d4-results"
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
                "--token-stdin",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            status = {item["id"]: item["status"] for item in payload["results"]}
            for test_id in ("T01", "T02", "T03", "T04", "T05", "T06", "T06b", "T07", "T08", "T09", "T12"):
                self.assertEqual(status[test_id], "PASS", test_id)
            self.assertEqual(status["T11"], "SKIPPED")
            self.assertEqual(status["T13"], "SKIPPED")
            self.assertNotIn(TEST_TOKEN, (evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertIn(mock_server.server.mcp_expected_host, payload["endpoint"].replace("http://", ""))

    def test_write_run_saves_exactly_once_and_second_client_matches(self) -> None:
        with MockServer() as mock_server:
            evidence_dir = self.tmp / "d4-write"
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
                "--token-stdin",
                "--allow-write",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertTrue(payload["saved"])
            self.assertEqual(payload["save_outcome"], "completed")
            self.assertTrue(payload["marker"].startswith("eternal-synthetic marker "))
            self.assertIsNotNone(payload["memory_id"])
            status = {item["id"]: item["status"] for item in payload["results"]}
            self.assertEqual(status["T10"], "PASS")
            self.assertEqual(status["T11"], "PASS")
            self.assertEqual(mock_server.server.mcp_save_contents, [payload["marker"]])
            self.assertNotIn(TEST_TOKEN, (evidence_dir / "result.json").read_text(encoding="utf-8"))

    def test_save_timeout_is_unknown_outcome_without_retry(self) -> None:
        with MockServer(timeout_saves=True) as mock_server:
            evidence_dir = self.tmp / "d4-timeout"
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
                "--token-stdin",
                "--allow-write",
                "--evidence-dir", str(evidence_dir),
                "--timeout", "0.5",
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 4, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["save_outcome"], "UNKNOWN_OUTCOME")
            t10 = next(item for item in payload["results"] if item["id"] == "T10")
            self.assertEqual(t10["status"], "UNKNOWN_OUTCOME")
            self.assertTrue(payload["marker"])
            # Exactly one save attempt: the timed-out save is never retried.
            self.assertEqual(mock_server.server.mcp_save_calls, 0)
        # Give the hung handler thread time to finish so its answer cannot leak into another test.
        time.sleep(SAVE_HANG_SECONDS + 0.2)

    def test_existing_evidence_directory_refused(self) -> None:
        with MockServer() as mock_server:
            evidence_dir = self.tmp / "d4-existing"
            evidence_dir.mkdir()
            (evidence_dir / "keep.json").write_text("{}", encoding="utf-8")
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
                "--token-stdin",
                "--allow-write",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertIn("REFUSED", result.stderr)
            self.assertTrue((evidence_dir / "keep.json").exists())

    def test_write_requires_evidence_directory(self) -> None:
        with MockServer() as mock_server:
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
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
            mock_server.server.mcp_saved = {"id": "f" * 8, "content": "eternal-synthetic marker resumecheck"}
            evidence_dir = self.tmp / "d4-resume"
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
                "--token-stdin",
                "--resume-marker", "eternal-synthetic marker resumecheck",
                "--evidence-dir", str(evidence_dir),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            payload = json.loads((evidence_dir / "result.json").read_text(encoding="utf-8"))
            status = {item["id"]: item["status"] for item in payload["results"]}
            self.assertEqual(status["T11"], "PASS")
            self.assertEqual(mock_server.server.mcp_save_calls, 0)

    def test_wrong_token_ends_in_failure(self) -> None:
        with MockServer() as mock_server:
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
                "--token-stdin",
                stdin=TEST_TOKEN.replace("7a", "8b") + "\n",
            )
            self.assertEqual(result.returncode, 1)

    def test_logs_leak_detected(self) -> None:
        with MockServer() as mock_server:
            logs = self.tmp / "logs.txt"
            logs.write_text("some audit line\ntoken=" + TEST_TOKEN + "\n", encoding="utf-8")
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
                "--token-stdin",
                "--logs-file", str(logs),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("leaked=token", result.stdout)

    def test_probe_mode_outputs_json(self) -> None:
        with MockServer() as mock_server:
            marker = "eternal-synthetic marker probe"
            mock_server.server.mcp_saved = {"id": "a" * 8, "content": marker}
            probe_file = self.tmp / "probe.json"
            probe_file.write_text(json.dumps({"query": marker, "project": PROJECT, "top_k": 10}), encoding="utf-8")
            result = run_script(
                "--url", f"http://127.0.0.1:{mock_server.port}/mcp",
                "--token-stdin",
                "--probe-file", str(probe_file),
                stdin=TEST_TOKEN + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            probe = json.loads(result.stdout)
            self.assertTrue(probe["initialized"])
            self.assertEqual(probe["search"]["results"][0]["exact"], True)


if __name__ == "__main__":
    unittest.main()
