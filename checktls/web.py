"""Check ALPN and the selected HTTP protocol on a verified, address-pinned TLS socket."""

from __future__ import annotations

import re
import socket
import ssl
import time

from . import DEFAULT_USER_AGENT
from .h2client import check_h2

NORMAL = ("h2", "http/1.1")
H2_ONLY = ("h2",)


def web_tone(value):
    return {"Yes": "info", "No": "info", "Failed": "warn", "Unknown": "unknown"}.get(value, "muted")


def alpn_available():
    """Check Python's TLS stack, independently of the OpenSSL executable."""
    if not ssl.HAS_ALPN:
        return False
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).set_alpn_protocols(list(NORMAL))
        return True
    except (AttributeError, NotImplementedError, OSError, ValueError):
        return False


def _authority(host, port):
    name = f"[{host}]" if ":" in host else host.encode("idna").decode("ascii")
    if not name.isascii() or re.search(r"[\x00-\x20\x7f/\\@?#]", name):
        raise ValueError("Invalid HTTP authority")
    return name if port == 443 else f"{name}:{port}"


def _remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise TimeoutError
    return seconds


def _http1(sock, authority, deadline):
    """Read only the status line. A split TCP segment is not a failed test."""
    request = (
        f"HEAD / HTTP/1.1\r\nHost: {authority}\r\n"
        f"User-Agent: {DEFAULT_USER_AGENT}\r\nConnection: close\r\n\r\n"
    )
    sock.settimeout(_remaining(deadline))
    sock.sendall(request.encode("ascii"))
    response = bytearray()
    while len(response) < 4096 and b"\n" not in response:
        sock.settimeout(_remaining(deadline))
        part = sock.recv(512)
        if not part:
            break
        response.extend(part)
    match = re.match(rb"HTTP/(1\.[01]) ([1-5][0-9]{2})(?: [^\r\n]*)?\r?\n", response)
    if not match:
        return dict(error="No valid HTTP/1.x status line")
    return dict(status=int(match[2]), http_version=match[1].decode("ascii"))


def _attempt(host, address, port, timeout, offer):
    result = dict(
        offered=list(offer),
        selected="Unknown",
        tls="",
        verified=False,
        settings=False,
        head=False,
        status=None,
        http_version="",
        error="",
    )
    try:
        authority = _authority(host, port)
        context = ssl.create_default_context()
        if offer:
            context.set_alpn_protocols(list(offer))
        deadline = time.monotonic() + timeout
        # Connect to the chosen IP but preserve the requested name for SNI, trust and HTTP.
        with socket.create_connection((address, port), timeout=timeout) as raw:
            raw.settimeout(_remaining(deadline))
            with context.wrap_socket(raw, server_hostname=host) as tls:
                result.update(verified=True, tls=tls.version() or "")
                if offer:
                    result["selected"] = tls.selected_alpn_protocol() or "None"
                else:
                    result["selected"] = "Unavailable"
                if result["selected"] == "h2":
                    result.update(check_h2(tls, authority, deadline))
                    if result["settings"]:
                        result["http_version"] = "2"
                elif offer == H2_ONLY:
                    # A TLS handshake without ALPN does not authorize a cleartext h2 upgrade.
                    if result["selected"] != "None":
                        result.update(selected="Unknown", error="Unexpected ALPN selection")
                elif result["selected"] in ("http/1.1", "None", "Unavailable"):
                    result["head"] = True
                    result.update(_http1(tls, authority, deadline))
                else:
                    result.update(selected="Unknown", error="Unexpected ALPN selection")
    except ssl.SSLCertVerificationError:
        result["error"] = "Certificate or hostname verification failed"
    except ssl.SSLError as exc:
        reason = getattr(exc, "reason", None)
        # Some Python/OpenSSL builds only include alert 120 in the error text.
        if not result["verified"] and (
            "NO_APPLICATION_PROTOCOL" in (reason or "")
            or "alert no application protocol" in str(exc).lower()
        ):
            result.update(
                selected="Rejected", error="TLS alert 120 · no common application protocol"
            )
        else:
            result["error"] = "TLS error · " + (reason or "connection failed")
    except (TimeoutError, socket.timeout):
        result["error"] = "Web check timed out"
    except (OSError, ValueError, NotImplementedError):
        result["error"] = "Web connection or local TLS configuration failed"
    return result


def probe_web(host, address, port, timeout):
    """Avoid a redundant h2-only connection when the first offer already selected h2."""
    offer = NORMAL if alpn_available() else ()
    first = _attempt(host, address, port, timeout, offer)
    attempts = [first]
    if first["selected"] in ("None", "http/1.1"):
        attempts.append(_attempt(host, address, port, timeout, H2_ONLY))
    return attempts


def http2_result(attempts):
    """A refusal can only be attributed to a tested, working TLS endpoint."""
    if not attempts:
        return "–"
    for item in attempts:
        if item["selected"] == "h2" and item["verified"]:
            return "Yes" if item["settings"] else "Failed"
    last = attempts[-1]
    if (
        attempts[0]["verified"]
        and tuple(last["offered"]) == H2_ONLY
        and (last["selected"] == "Rejected" or (last["verified"] and last["selected"] == "None"))
    ):
        return "No"
    return "Unknown"


def web_overview(attempts):
    selected = attempts[0]["selected"] if attempts else "–"
    result = http2_result(attempts)
    return dict(
        web_checked=bool(attempts),
        alpn=selected,
        alpn_tone=(
            "muted"
            if not attempts
            else "unknown"
            if selected in ("Unknown", "Unavailable")
            else "info"
        ),
        http2=result,
        http2_tone=web_tone(result),
    )


def web_rows(attempts):
    """Each detail row contains evidence from exactly one TLS connection."""
    for item in attempts:
        selected = item["selected"]
        status = item["status"]
        version = item["http_version"]
        head = f"HTTP/{version} {status}" if status else "Failed" if item["head"] else "–"
        settings = "Yes" if item["settings"] else "Failed" if selected == "h2" else "–"
        note = item["error"]
        if selected == "h2":
            outcome = "Yes" if item["settings"] else "Failed"
            if not note:
                note = (
                    "Response received" if status else "Protocol confirmed. Install h2 for HEAD /."
                )
            if item["settings"] and tuple(item["offered"]) == H2_ONLY:
                note = "Confirmed with h2 alone. " + note
        elif tuple(item["offered"]) == H2_ONLY:
            outcome = http2_result(attempts)
            note = note or "The peer did not select h2."
        else:
            outcome = "–"
            if not note and selected == "None":
                note = "HTTP/1.x fallback without ALPN"
            if selected == "Unavailable":
                note = "Python lacks ALPN support. " + note
        yield (
            ", ".join(item["offered"]) or "None",
            selected,
            item["tls"].replace("TLSv", "TLS ") or "–",
            outcome,
            settings,
            head,
            note or "–",
        )
