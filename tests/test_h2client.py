"""In-memory HTTP/2 peers for the built-in preface check and optional HEAD request."""

import struct
import time
import unittest
from unittest.mock import patch

from checktls import h2client

SETTINGS = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
ACK = b"\x00\x00\x00\x04\x01\x00\x00\x00\x00"


class Peer:
    def __init__(self, data=b"", chunk=8192):
        self.data = data
        self.chunk = chunk
        self.sent = []
        self.timeouts = []

    def settimeout(self, seconds):
        self.timeouts.append(seconds)

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, count):
        n = min(self.chunk, count)
        data, self.data = self.data[:n], self.data[n:]
        return data

    def check(self):
        return h2client.check_h2(self, "[::1]:9443", time.monotonic() + 5)


class Preface(unittest.TestCase):
    def setUp(self):
        fallback = patch.object(h2client, "_backend", return_value=None)
        fallback.start()
        self.addCleanup(fallback.stop)

    def test_byte_fragments_and_unknown_setting(self):
        self.assertEqual(h2client.h2_version(), "")
        data = b"\x00\x00\x06" + SETTINGS[3:] + struct.pack("!HI", 65000, 1234)
        peer = Peer(data + b"unused", chunk=1)
        self.assertEqual(peer.check(), dict(settings=True, status=None, head=False, error=""))
        self.assertEqual(peer.sent, [b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + SETTINGS, ACK])
        self.assertEqual(peer.data, b"unused")
        self.assertTrue(all(0 < n <= 5 for n in peer.timeouts))

    def test_bad_preface(self):
        for data in [
            b"",
            ACK,
            SETTINGS[:-1],
            SETTINGS[:-1] + b"\x01",
            b"HTTP/1.1 200 OK\r\n",
            b"\x00\x00\x01" + SETTINGS[3:] + b"x",
            b"\x00\x00\x06" + SETTINGS[3:] + b"abc",
            b"\x00\x40\x02" + SETTINGS[3:] + b"secret",
        ]:
            with self.subTest(data=data):
                peer = Peer(data)
                result = peer.check()
                self.assertTrue(result["error"])
                self.assertFalse(result["settings"])
                self.assertFalse(result["head"])
                self.assertNotIn("secret", str(result))
                self.assertEqual(len(peer.sent), 1)

    def test_invalid_settings(self):
        for code, value in [(2, 1), (4, 2**31), (5, 0), (5, 2**24), (8, 2), (9, 2)]:
            with self.subTest(code=code, value=value):
                data = b"\x00\x00\x06" + SETTINGS[3:] + struct.pack("!HI", code, value)
                self.assertIn("Invalid", Peer(data).check()["error"])

    def test_expired_deadline_and_socket_errors(self):
        peer = Peer(SETTINGS)
        self.assertIn("timed out", h2client.check_h2(peer, "example.org", 0)["error"])
        self.assertFalse(peer.sent)
        for exc in (OSError("private text"), TimeoutError("private text")):
            with patch.object(peer, "recv", side_effect=exc):
                result = peer.check()
                self.assertNotIn("private", result["error"])
                self.assertTrue(result["error"])


@unittest.skipUnless(h2client.h2_version(), "Optional h2 package unavailable")
class Head(unittest.TestCase):
    def test_status_on_original_stream(self):
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import RequestReceived, SettingsAcknowledged

        for status in (204, 301, 403, 503):
            with self.subTest(status=status):
                client = Peer(chunk=3)
                server = H2Connection(config=H2Configuration(client_side=False))
                server.initiate_connection()
                observed = []

                def reply(data):
                    for event in server.receive_data(data):
                        observed.append(event)
                        if isinstance(event, RequestReceived):
                            server.send_headers(1, [(":status", "103")])
                            server.send_headers(1, [(":status", str(status))], end_stream=True)
                    client.data += server.data_to_send()

                client.sendall = reply
                self.assertEqual(
                    client.check(), dict(settings=True, status=status, head=True, error="")
                )
                self.assertTrue(any(isinstance(e, SettingsAcknowledged) for e in observed))
                requests = [e for e in observed if isinstance(e, RequestReceived)]
                self.assertEqual(len(requests), 1)
                request = dict(requests[0].headers)
                self.assertEqual(request[b":authority"], b"[::1]:9443")
                self.assertEqual(request[b":path"], b"/")
                self.assertEqual(request[b":method"], b"HEAD")

    def test_early_response_failure_retains_preface_evidence(self):
        reset = b"\x00\x00\x04\x03\x00" + struct.pack("!II", 1, 8)
        for reply in [b"", reset, b"HTTP/1.1 401 Unauthorized\r\n"]:
            result = Peer(SETTINGS + reply).check()
            self.assertTrue(result["settings"] and result["head"])
            self.assertIsNone(result["status"])
            self.assertTrue(result["error"])
            self.assertNotIn("Unauthorized", result["error"])

    def test_bounded_response(self):
        # Unknown extension frames must not turn the request into an unbounded read.
        extra = b"\x00\x40\x00\xff" + bytes(5 + 16384)
        peer = Peer(SETTINGS + 9 * extra)
        self.assertIn("limit", peer.check()["error"])
        self.assertEqual(len(peer.data), 9 * len(extra) - h2client._RESPONSE_LIMIT)
