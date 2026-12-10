"""Operational HTTP/TLS probes."""

from __future__ import annotations

import ssl
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from collections.abc import Iterator

from helpers import REPO

from eternal import ops

TLS_FIXTURES = REPO / "tests" / "fixtures" / "ollama-tls"


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"models":[{"name":"nomic-embed-text:latest"}]}')

    def log_message(self, _format: str, *_args: object) -> None:
        pass


@contextmanager
def local_tls_server(certificate: str) -> Iterator[int]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread: threading.Thread | None = None
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(TLS_FIXTURES / certificate)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        yield server.server_address[1]
    finally:
        if thread is not None:
            server.shutdown()
            thread.join()
        server.server_close()


class HttpsProbeTests(unittest.TestCase):

    def test_trusted_ip_san_returns_response(self) -> None:
        with local_tls_server("server.pem") as port:
            result = ops.https_probe(port, "/api/tags", ca_file=TLS_FIXTURES / "ca.pem")

        self.assertEqual(result.status, 200)
        self.assertIn("nomic-embed-text:latest", result.body)

    def test_untrusted_ca_fails_closed(self) -> None:
        with local_tls_server("server.pem") as port:
            result = ops.https_probe(port, "/api/tags", ca_file=TLS_FIXTURES / "untrusted-ca.pem")

        self.assertIsNone(result.status)
        self.assertEqual(result.body, "")

    def test_wrong_ip_san_fails_closed(self) -> None:
        with local_tls_server("wrong-san-server.pem") as port:
            result = ops.https_probe(port, "/api/tags", ca_file=TLS_FIXTURES / "ca.pem")

        self.assertIsNone(result.status)
        self.assertEqual(result.body, "")


if __name__ == "__main__":
    unittest.main()
