"""Operational HTTP/TLS probes.

TLS tests require a local ``openssl`` executable. They generate ephemeral
certificates in a temporary directory and never use repository fixtures or the
network.
"""

from __future__ import annotations

import os
import http.client
import json
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from collections.abc import Iterator
from pathlib import Path

from helpers import REPO

from eternal import ops


class _Handler(BaseHTTPRequestHandler):
    body = b'{"models":[{"name":"nomic-embed-text:latest"}]}'

    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, _format: str, *_args: object) -> None:
        pass


@contextmanager
def local_tls_server(certificate: Path, key: Path) -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread: threading.Thread | None = None
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        yield server.server_address[1]
    finally:
        if thread is not None:
            server.shutdown()
            thread.join()
        server.server_close()


def _openssl(directory: Path, *args: str) -> None:
    executable = shutil.which("openssl")
    if executable is None:
        raise RuntimeError("OpenSSL is required to run TLS probe tests")
    result = subprocess.run(
        [executable, *args],
        cwd=directory,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise RuntimeError(f"OpenSSL test-certificate generation failed: {result.stderr.strip()}")


def _external_test_tempdir() -> Path:
    repository = REPO.resolve()
    for candidate in (Path(tempfile.gettempdir()), Path("/tmp")):
        try:
            resolved = candidate.resolve()
        except OSError:
            continue
        if resolved.is_dir() and os.access(resolved, os.W_OK) and not resolved.is_relative_to(repository):
            return resolved
    raise RuntimeError("no writable temporary directory exists outside the repository")


def _make_signed_server(directory: Path, name: str, san: str) -> tuple[Path, Path]:
    key = f"{name}.key"
    request = f"{name}.csr"
    _openssl(
        directory,
        "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", request,
        "-subj", f"/CN={name}",
    )
    extensions = directory / f"{name}.ext"
    extensions.write_text(
        "[server_cert]\n"
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        f"subjectAltName={san}\n"
    )
    certificate = directory / f"{name}.pem"
    _openssl(
        directory,
        "x509", "-req", "-in", request, "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", certificate.name, "-days", "1", "-sha256",
        "-extfile", extensions.name, "-extensions", "server_cert",
    )
    return certificate, directory / key


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL not available for temporary TLS fixtures")
class HttpsProbeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary_directory = tempfile.TemporaryDirectory(
            prefix="eternal-tls-test-", dir=_external_test_tempdir()
        )
        cls.addClassCleanup(cls._temporary_directory.cleanup)
        cls.tls_dir = Path(cls._temporary_directory.name)
        _openssl(
            cls.tls_dir,
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
            "-subj", "/CN=Eternal-Test-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        )
        _openssl(
            cls.tls_dir,
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "untrusted-ca.key", "-out", "untrusted-ca.pem", "-days", "1",
            "-subj", "/CN=Eternal-Untrusted-Test-CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        )
        cls.server_certificate, cls.server_key = _make_signed_server(cls.tls_dir, "server", "IP:127.0.0.1")
        cls.wrong_san_certificate, cls.wrong_san_key = _make_signed_server(cls.tls_dir, "wrong-san-server", "IP:127.0.0.2")

    def test_certificates_are_temporary_and_outside_repository(self) -> None:
        self.assertTrue(self.tls_dir.is_dir())
        self.assertFalse(self.tls_dir.is_relative_to(REPO))

    def test_temp_directory_falls_back_when_default_is_inside_repository(self) -> None:
        with mock.patch("test_ops.tempfile.gettempdir", return_value=str(REPO)):
            directory = _external_test_tempdir()
        self.assertFalse(directory.is_relative_to(REPO.resolve()))

    def test_trusted_ip_san_returns_response(self) -> None:
        with local_tls_server(self.server_certificate, self.server_key) as port:
            result = ops.https_probe(port, "/api/tags", ca_file=self.tls_dir / "ca.pem")
        self.assertEqual(result.status, 200)
        self.assertIn("nomic-embed-text:latest", result.body)

    def test_https_probe_reads_a_bounded_json_body_past_512_bytes(self) -> None:
        _Handler.body = b'{"padding":"' + (b"x" * 700) + b'","models":[{"name":"nomic-embed-text:latest"}]}'
        try:
            with local_tls_server(self.server_certificate, self.server_key) as port:
                result = ops.https_probe(port, "/api/tags", ca_file=self.tls_dir / "ca.pem")
        finally:
            _Handler.body = b'{"models":[{"name":"nomic-embed-text:latest"}]}'
        self.assertEqual(result.status, 200)
        self.assertIn("nomic-embed-text:latest", result.body)

    def test_https_probe_reports_oversized_response(self) -> None:
        _Handler.body = b"x" * (64 * 1024 + 1)
        try:
            with local_tls_server(self.server_certificate, self.server_key) as port:
                result = ops.https_probe(port, "/api/tags", ca_file=self.tls_dir / "ca.pem")
        finally:
            _Handler.body = b'{"models":[{"name":"nomic-embed-text:latest"}]}'
        self.assertEqual(result.status, 200)
        self.assertEqual(result.error, "response exceeds 64 KiB")

    def test_untrusted_ca_fails_closed(self) -> None:
        with local_tls_server(self.server_certificate, self.server_key) as port:
            result = ops.https_probe(port, "/api/tags", ca_file=self.tls_dir / "untrusted-ca.pem")
        self.assertIsNone(result.status)
        self.assertEqual(result.body, "")

    def test_wrong_ip_san_fails_closed(self) -> None:
        with local_tls_server(self.wrong_san_certificate, self.wrong_san_key) as port:
            result = ops.https_probe(port, "/api/tags", ca_file=self.tls_dir / "ca.pem")
        self.assertIsNone(result.status)
        self.assertEqual(result.body, "")


class WaitUntilTests(unittest.TestCase):
    def test_late_success_is_not_accepted(self) -> None:
        now = [0.0]

        def predicate() -> bool:
            now[0] = 15.0
            return True

        self.assertFalse(ops.wait_until(predicate, timeout=12, clock=lambda: now[0]))

    def test_no_probe_starts_after_deadline(self) -> None:
        called = False
        ticks = iter([0.0, 12.1])

        def predicate() -> bool:
            nonlocal called
            called = True
            return True

        self.assertFalse(ops.wait_until(predicate, timeout=12, clock=lambda: next(ticks)))
        self.assertFalse(called)

    def test_sleep_is_capped_at_remaining_time(self) -> None:
        now = [0.0]
        sleeps: list[float] = []

        def sleep(seconds: float) -> None:
            sleeps.append(seconds)
            now[0] += seconds

        self.assertFalse(
            ops.wait_until(lambda: False, timeout=12, interval=5, sleep=sleep, clock=lambda: now[0])
        )
        self.assertEqual(sleeps, [5, 5, 2])


class HttpExceptionTests(unittest.TestCase):
    def test_http_protocol_error_becomes_probe_failure(self) -> None:
        connection = mock.Mock()
        connection.getresponse.side_effect = http.client.BadStatusLine("invalid")
        with mock.patch("eternal.ops.http.client.HTTPConnection", return_value=connection):
            result = ops.http_probe(8080, "/health")
        self.assertEqual(result, ops.Probe(None, ""))
        connection.close.assert_called_once()

    def test_https_protocol_error_becomes_probe_failure(self) -> None:
        connection = mock.Mock()
        connection.getresponse.side_effect = http.client.BadStatusLine("invalid")
        with (
            mock.patch("eternal.ops.ssl.create_default_context"),
            mock.patch("eternal.ops.http.client.HTTPSConnection", return_value=connection),
        ):
            result = ops.https_probe(8443, "/health", ca_file=Path("/ca.pem"))
        self.assertEqual(result, ops.Probe(None, ""))
        connection.close.assert_called_once()


class TailscaleServeTests(unittest.TestCase):
    def runner_for(self, payload: object) -> mock.Mock:
        runner = mock.Mock()
        runner.which.return_value = "/usr/bin/tailscale"
        runner.run.return_value = mock.Mock(returncode=0, stdout=json.dumps(payload))
        return runner

    def test_unconfigured_null_is_a_normal_failure(self) -> None:
        ok, findings = ops.check_tailscale_serve(
            self.runner_for(None), 8443, 8765, ["cg-host.example.ts.net:8443"]
        )
        self.assertFalse(ok)
        self.assertTrue(findings)
        self.assertNotIn("UNKNOWN", findings[0])

    def test_unexpected_json_shape_is_unknown(self) -> None:
        ok, findings = ops.check_tailscale_serve(
            self.runner_for([]), 8443, 8765, ["cg-host.example.ts.net:8443"]
        )
        self.assertFalse(ok)
        self.assertIn("UNKNOWN", findings[0])

    def test_foreground_funnel_is_detected(self) -> None:
        payload = {
            "AllowFunnel": {},
            "Foreground": {
                "session-id": {"AllowFunnel": {"cg-host.example.ts.net:8443": True}}
            },
            "TCP": {"8443": {"HTTPS": True}},
            "Web": {
                "cg-host.example.ts.net:8443": {
                    "Handlers": {"/": {"Proxy": "http://127.0.0.1:8765"}}
                }
            },
        }
        ok, findings = ops.check_tailscale_serve(
            self.runner_for(payload), 8443, 8765, ["cg-host.example.ts.net:8443"]
        )
        self.assertFalse(ok)
        self.assertTrue(any("Funnel is enabled" in finding for finding in findings))
        self.assertNotIn("cg-host.example.ts.net", str(findings))


class StateFileTests(unittest.TestCase):
    def test_load_rejects_invalid_artifacts_and_history_types(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.json"
            state = ops.StateFile(path)
            for field, value in (("artifacts", []), ("history", "not-a-list")):
                with self.subTest(field=field):
                    path.write_text(json.dumps({"schemaVersion": 1, field: value}))
                    with self.assertRaisesRegex(ops.EternalError, field):
                        state.load()


if __name__ == "__main__":
    unittest.main()
