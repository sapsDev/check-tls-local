"""Extract a leaf OCSP staple from OpenSSL's private -msgfile handshake trace.

Only the certificate framing is decoded here. OpenSSL must still verify the
response against the leaf and issuer before it can affect revocation status.
"""

from __future__ import annotations

import re
from pathlib import Path

# OpenSSL's default certificate list limit is 100 KiB. Allow for its hex dump
# plus other handshake messages, without reading an unbounded trace into memory.
_TRACE_LIMIT = 2 * 1024 * 1024
_INBOUND = re.compile(
    rb"^<<< TLS 1\.([0-3]), Handshake \[length ([0-9a-fA-F]{4,6})\], (\w+)[ \t]*\r?$", re.M
)
_NEXT = re.compile(rb"^(?:<<<|>>>) ", re.M)


def _vector(data, width):
    """Return one TLS length-prefixed field and the unconsumed bytes."""
    end = width + int.from_bytes(data[:width], "big")
    if len(data) < end:
        raise ValueError
    return data[width:end], data[end:]


def _exact(data, width):
    field, rest = _vector(data, width)
    if rest or not field:
        raise ValueError
    return field


def _body(trace, header, message_type):
    end = _NEXT.search(trace, header.end())
    block = trace[header.end() : end.start() if end else None]
    message = bytes.fromhex(block.decode("ascii"))
    if len(message) != int(header[2], 16) or message[:1] != bytes([message_type]):
        raise ValueError
    return _exact(memoryview(message)[1:], 3)


def _leaf_status(body):
    # RFC 8446 section 4.4.2.1 places status_request on a CertificateEntry.
    # A staple on an intermediate is not evidence about the server certificate.
    context, rest = _vector(body, 1)
    leaf, rest = _vector(_exact(rest, 3), 3)
    if context or not leaf:
        raise ValueError
    extensions, _ = _vector(rest, 2)
    status = None
    while extensions:
        kind = int.from_bytes(extensions[:2], "big")
        payload, extensions = _vector(extensions[2:], 2)
        if kind == 5:
            if status is not None:
                raise ValueError
            status = payload
    return status


def _certificate_status(trace):
    incoming = _INBOUND.finditer(trace)
    for header in incoming:
        if header[3] in (b"CompressedCertificate", b"Finished", b"CertificateStatus"):
            break
        if header[3] != b"Certificate":
            continue
        body = _body(trace, header, 11)
        if header[1] == b"3":
            return _leaf_status(body)
        # RFC 6066 section 8 requires CertificateStatus immediately after Certificate.
        leaf, _ = _vector(_exact(body, 3), 3)
        following = next(incoming, None)
        if not leaf or not following or following[1] != header[1]:
            break
        if following[3] == b"CertificateStatus":
            return _body(trace, following, 22)
        if following[3] in (b"ServerKeyExchange", b"CertificateRequest", b"ServerHelloDone"):
            return None
        break
    raise ValueError


def read_staple(path: Path, output: str) -> tuple[str, bytes | None, str]:
    """Read only messages received by s_client, never a status from peer text."""
    try:
        with path.open("rb") as stream:
            trace = stream.read(_TRACE_LIMIT + 1)
        if len(trace) > _TRACE_LIMIT:
            return "UNAVAILABLE", None, "OCSP stapling trace exceeded the size limit"
        status = _certificate_status(trace)
        if status is None:
            # Application data can follow the certificate and must not count.
            preamble = output.partition("-----BEGIN CERTIFICATE-----")[0]
            if re.search(r"^OCSP response: no response sent[ \t]*\r?$", preamble, re.M):
                return "ABSENT", None, "No stapled OCSP response sent"
            return "UNAVAILABLE", None, "OpenSSL did not confirm whether the server sent a staple"
        if status[:1] != b"\x01":
            raise ValueError
        return "PRESENT", bytes(_exact(status[1:], 3)), ""
    except (OSError, ValueError):
        return "UNAVAILABLE", None, "Missing, incomplete or unsupported OCSP stapling trace"
