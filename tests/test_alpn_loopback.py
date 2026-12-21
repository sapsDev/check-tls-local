"""Exercise ALPN through the real CLI against temporary, trusted loopback TLS listeners."""

import os
import socketserver
import ssl
import threading
import unittest
from unittest.mock import patch

from tests import test_loopback as local

HTTP1 = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def serve_h2(tls, stream, requests, fake):
    """Answer a compatible h2 client, or just supply the empty SETTINGS frame."""
    from checktls.h2client import h2_version

    if fake or not h2_version():
        header = stream.read(9)
        stream.read(int.from_bytes(header[:3], "big"))
        tls.sendall(HTTP1 if fake else bytes.fromhex("000000 04 00 00000000"))
        if not fake:
            stream.read(9)  # SETTINGS acknowledgement
        return

    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.events import RequestReceived

    server = H2Connection(config=H2Configuration(client_side=False, header_encoding="ascii"))
    server.initiate_connection()
    tls.sendall(server.data_to_send())
    server.receive_data(PREFACE)
    while data := stream.read1(16384):
        for event in server.receive_data(data):
            if isinstance(event, RequestReceived):
                requests.append(dict(event.headers))
                # A denial still proves that HTTP/2 application data was exchanged.
                server.send_headers(event.stream_id, [(":status", "403")], end_stream=True)
        tls.sendall(server.data_to_send())


class HTTPSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            with self.server.context.wrap_socket(self.request, server_side=True) as tls:
                self.server.negotiated.append(tls.selected_alpn_protocol())
                with tls.makefile("rb") as stream:
                    line = stream.readline(128)
                    if line.startswith(b"HEAD "):
                        self.server.requests.append(line)
                        while stream.readline(8192) not in (b"", b"\r\n"):
                            pass
                        tls.sendall(HTTP1)
                    elif line == b"PRI * HTTP/2.0\r\n":
                        tail = stream.read(len(PREFACE) - len(line))
                        if line + tail == PREFACE:
                            serve_h2(tls, stream, self.server.requests, self.server.fake)
        except OSError:
            # The TCP check and certificate-only handshakes can close immediately.
            pass


@unittest.skipUnless(local.OPENSSL and ssl.HAS_ALPN, "OpenSSL and Python ALPN support required")
class ALPNLoopback(local.Loopback):
    def setUp(self):
        super().setUp()
        if "LibreSSL" in local.command(local.OPENSSL, "version"):
            self.skipTest("The certificate fixture requires OpenSSL")
        local.TLSTests.make_cert(self, "root", "P-384")
        local.TLSTests.make_cert(self, "leaf", "P-384", "root")

    def check_web(self, protocols, *args, fake=False, disabled=False):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.dir / "leaf.pem", self.dir / "leaf.key")
        if protocols:
            context.set_alpn_protocols(protocols)
        env = {"SSL_CERT_FILE": str(self.dir / "root.pem")}
        # scan_report runs the tool in a temporary working directory.
        if os.environ.get("PYTHONPATH"):
            env["PYTHONPATH"] = os.pathsep.join(
                os.path.abspath(p) for p in os.environ["PYTHONPATH"].split(os.pathsep) if p
            )
        with socketserver.TCPServer((local.HOST, 0), HTTPSHandler) as server:
            server.context, server.fake = context, fake
            server.requests, server.negotiated = [], []
            thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            port = server.server_address[1]
            target = (
                ["--port", str(port), "--no-http"] if disabled else ["--services", f"https:{port}"]
            )
            try:
                with patch.dict(os.environ, env):
                    text, html, report = self.scan_report(
                        *target,
                        "--pqc",
                        "off",
                        "--pqc-openssl",
                        local.OPENSSL,
                        "--no-ping",
                        "--warn-days",
                        "0",
                        "--revocation",
                        "off",
                        "--tables",
                        "alpn",
                        "--width",
                        "244",
                        *args,
                    )
            finally:
                server.shutdown()
                thread.join()
        self.assertTrue(report["results"][0]["local"]["verified"])
        row = report["admin"]["endpoints"][0]
        self.assertEqual(row["web_checked"], not disabled)
        if disabled:
            self.assertFalse(server.requests)
            self.assertFalse(any(server.negotiated))
        else:
            self.assertIn("ALPN", text)
            self.assertIn("ALPN", html)
        self.h2_requests = [r for r in server.requests if isinstance(r, dict)]
        self.html = html
        self.code = report["admin"]["exit_code"]
        return row["alpn"], row["http2"]

    def test_h2_selected_and_answered(self):
        from checktls.h2client import h2_version

        self.assertEqual(self.check_web(["h2", "http/1.1"], "--require-http2"), ("h2", "Yes"))
        self.assertEqual(self.code, 0)
        if h2_version():
            self.assertEqual(len(self.h2_requests), 1)
            self.assertIn("HTTP/2 403", self.html)
            headers = self.h2_requests[0]
            self.assertEqual(headers[":method"], "HEAD")
            self.assertEqual(headers[":path"], "/")
            self.assertEqual(headers[":scheme"], "https")
            self.assertRegex(headers[":authority"], r"^127\.0\.0\.1:\d+$")
        else:
            self.assertNotIn("HTTP/2 403", self.html)

    def test_h2_works_only_when_requested_alone(self):
        self.assertEqual(self.check_web(["http/1.1", "h2"], "--require-http2"), ("http/1.1", "Yes"))
        self.assertEqual(self.code, 0)

    def test_http1_only_and_explicit_requirement(self):
        self.assertEqual(self.check_web(["http/1.1"]), ("http/1.1", "No"))
        self.assertEqual(self.code, 0)
        self.assertEqual(self.check_web(["http/1.1"], "--require-http2"), ("http/1.1", "No"))
        self.assertEqual(self.code, 1)

    def test_no_alpn_is_distinct_from_negotiated_http1(self):
        self.assertEqual(self.check_web([]), ("None", "No"))
        self.assertIn("HTTP/1.1 200", self.html)

    def test_claiming_h2_is_insufficient(self):
        self.assertEqual(self.check_web(["h2"], "--require-http2", fake=True), ("h2", "Failed"))
        self.assertEqual(self.code, 1)

    def test_no_http_sends_no_web_data(self):
        self.assertEqual(self.check_web(["h2", "http/1.1"], disabled=True), ("–", "–"))
