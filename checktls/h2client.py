"""Confirm HTTP/2 framing and optionally request HEAD / over an established h2 socket."""

from __future__ import annotations

import re
import socket
import struct
import time
from functools import lru_cache

from . import DEFAULT_USER_AGENT

# RFC 9113 §§3.4, 6.5. The library-free client only exchanges connection prefaces.
_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
_SETTINGS = struct.pack("!3xBBI", 4, 0, 0)
_ACK = struct.pack("!3xBBI", 4, 1, 0)
_MAX_FRAME = 16384
_RESPONSE_LIMIT = 128 * 1024


@lru_cache(maxsize=1)
def _backend():
    try:
        import h2.connection
        import h2.events
        import h2.exceptions
    except (ImportError, OSError, SyntaxError, TypeError):
        return None
    return h2 if getattr(h2, "__version__", "").startswith("4.") else None


def h2_version() -> str:
    """Return an empty string when only the built-in SETTINGS check is available."""
    backend = _backend()
    return backend.__version__ if backend else ""


class _Failure(Exception):
    """Only static, locally defined explanations may reach the report."""


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _send(sock, data, deadline):
    if data:
        sock.settimeout(_remaining(deadline))
        sock.sendall(data)


def _read(sock, count, deadline):
    sock.settimeout(_remaining(deadline))
    data = sock.recv(count)
    if not data:
        raise _Failure("Connection closed before the HTTP/2 check completed")
    return data


def _exact(sock, size, deadline):
    buf = bytearray()
    while len(buf) < size:
        buf.extend(_read(sock, size - len(buf), deadline))
    return bytes(buf)


def _server_preface(sock, deadline):
    header = _exact(sock, 9, deadline)
    length = int.from_bytes(header[:3], "big")
    frame_type, flags, stream = struct.unpack("!BBI", header[3:])
    if frame_type != 4 or flags & 1 or stream & 0x7FFFFFFF:
        raise _Failure("Expected initial HTTP/2 SETTINGS on stream 0")
    if length > _MAX_FRAME or length % 6:
        raise _Failure("Invalid HTTP/2 SETTINGS length")
    payload = _exact(sock, length, deadline)
    # Validate each setting, including duplicates. Ignore unknown extensions.
    for key, value in struct.iter_unpack("!HI", payload):
        if (
            (key == 2 and value != 0)  # A server cannot enable push.
            or (key == 4 and value > 0x7FFFFFFF)
            or (key == 5 and not _MAX_FRAME <= value <= 0xFFFFFF)
            or (key in (8, 9) and value > 1)
        ):
            raise _Failure("Invalid HTTP/2 SETTINGS value")
    return header + payload


def _response(sock, client, events, deadline):
    remaining = _RESPONSE_LIMIT
    while remaining:
        data = _read(sock, min(remaining, _MAX_FRAME), deadline)
        remaining -= len(data)
        for event in client.receive_data(data):
            if isinstance(event, events.ConnectionTerminated):
                raise _Failure("HTTP/2 connection terminated before a final response")
            if getattr(event, "stream_id", None) != 1:
                continue
            if isinstance(event, events.StreamReset):
                raise _Failure("HTTP/2 HEAD stream reset")
            if isinstance(event, events.ResponseReceived):
                codes = [v for k, v in event.headers if k == b":status"]
                if len(codes) != 1 or not re.fullmatch(rb"[2-5][0-9]{2}", codes[0]):
                    raise _Failure("Invalid HTTP/2 response status")
                return int(codes[0])
        _send(sock, client.data_to_send(), deadline)
    raise _Failure("HTTP/2 response exceeded the read limit")


def check_h2(sock, authority: str, deadline: float) -> dict:
    """Check the same verified TLS socket that negotiated h2. The caller closes it."""
    result = dict(settings=False, status=None, error="", head=False)
    backend = _backend()
    try:
        if backend:
            client = backend.connection.H2Connection()
            client.initiate_connection()
            _send(sock, client.data_to_send(), deadline)
        else:
            _send(sock, _PREFACE + _SETTINGS, deadline)

        frame = _server_preface(sock, deadline)
        if not backend:
            _send(sock, _ACK, deadline)
            result["settings"] = True
            return result

        try:
            client.receive_data(frame)
            _send(sock, client.data_to_send(), deadline)
            result["settings"] = True
            headers = [
                (":method", "HEAD"),
                (":scheme", "https"),
                (":authority", authority),
                (":path", "/"),
                ("user-agent", DEFAULT_USER_AGENT),
            ]
            client.send_headers(1, headers, end_stream=True)
            result["head"] = True
            _send(sock, client.data_to_send(), deadline)
            result["status"] = _response(sock, client, backend.events, deadline)
        except (backend.exceptions.H2Error, ValueError, OverflowError, struct.error):
            result["error"] = "HTTP/2 protocol error"
    except _Failure as exc:
        result["error"] = str(exc)
    except (TimeoutError, socket.timeout):
        result["error"] = "HTTP/2 check timed out"
    except OSError:
        result["error"] = "HTTP/2 socket error"
    return result
