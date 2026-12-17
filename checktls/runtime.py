"""Portable client selection, network helpers, UTF-8 output and atomic file writes."""

from __future__ import annotations

import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from pathlib import Path

from . import DEFAULT_USER_AGENT


def run_command(
    command: list[str],
    *,
    timeout: int,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run without a shell or interactive input. Decode diagnostics consistently."""
    return subprocess.run(
        command,
        input=input_text if input_text is not None else "",
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
        env=env,
    )


def ping_check(host: str, *, count: int = 1, timeout: int = 1) -> bool:
    """Optional reachability hint. Platform timeout units and flags vary."""
    if sys.platform == "win32":
        command = ["ping.exe", "/n", str(count), "/w", str(timeout * 1000), host]
    elif sys.platform.startswith("sunos"):
        # Solaris ping takes the destination followed by a timeout in seconds.
        command = ["/usr/sbin/ping", host, str(count * timeout)]
    elif sys.platform == "darwin" and ":" in host:
        command = ["ping6", "-c", str(count), host]
    else:
        wait = timeout * 1000 if sys.platform == "darwin" else timeout
        command = ["ping", "-c", str(count), "-W", str(wait), host]
    try:
        return run_command(command, timeout=max(3, count * timeout + 2)).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def resolve_cname(host: str, *, timeout: int = 3, max_depth: int = 10) -> str:
    """Follow aliases only when dig is installed. Preserve the original TLS name."""
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return "-"

    dig = shutil.which("dig")
    if not dig:
        return "-"
    current = host.rstrip(".")
    seen = {current.lower()}
    aliases: list[str] = []
    for _ in range(max_depth):
        try:
            result = run_command([dig, "+short", "-t", "CNAME", "-q", current], timeout=timeout)
        except (OSError, subprocess.TimeoutExpired):
            break
        if result.returncode or not result.stdout.strip():
            break
        target = result.stdout.strip().splitlines()[0].rstrip(".")
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", target) or target.lower() in seen:
            break
        seen.add(target.lower())
        aliases.append(target)
        current = target
    return " -> ".join(aliases) if aliases else "-"


def resolve_addresses(host: str, port: int) -> list[str]:
    """Deduplicate addresses in resolver order, including for --one-address."""
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(
        dict.fromkeys(
            address[0]
            for family, _, _, _, address in records
            if family in (socket.AF_INET, socket.AF_INET6)
        )
    )


def tcp_check(host: str, port: int, *, timeout: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def detect_http_service(host: str, port: int, *, timeout: int) -> bool:
    """Recognize HTTP by its status line, independent of the port number."""
    try:
        context = ssl.create_default_context()
        if ssl.HAS_ALPN:
            context.set_alpn_protocols(["http/1.1"])
        authority = f"[{host}]" if ":" in host else host.encode("idna").decode("ascii")
        if port != 443:
            authority += f":{port}"
        request = (
            f"HEAD / HTTP/1.1\r\n"
            f"Host: {authority}\r\n"
            f"User-Agent: {DEFAULT_USER_AGENT}\r\n"
            "Connection: close\r\n\r\n"
        )
        with socket.create_connection((host, port), timeout=timeout) as raw_socket:
            with context.wrap_socket(raw_socket, server_hostname=host) as tls_socket:
                tls_socket.sendall(request.encode("ascii"))
                return tls_socket.recv(512).startswith(b"HTTP/")
    except (OSError, UnicodeError, NotImplementedError):
        return False


def plain_text(value):
    """Keep untrusted server output from moving terminal cursors or faking rows."""
    return " ".join(
        re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(value)).split()
    )


def default_openssl() -> str:
    """Prefer Homebrew over Apple's LibreSSL. Honor PATH on other platforms."""
    if sys.platform == "darwin":
        for prefix in ("/opt/homebrew", "/usr/local"):
            candidate = Path(prefix) / "opt/openssl@3/bin/openssl"
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    if sys.platform == "win32" and not shutil.which("openssl"):
        for variable, folder in (
            ("ProgramFiles", "OpenSSL-Win64"),
            ("ProgramFiles(x86)", "OpenSSL-Win32"),
        ):
            root = os.environ.get(variable)
            if root:
                candidate = Path(root) / folder / "bin/openssl.exe"
                if candidate.is_file():
                    return str(candidate)
    return "openssl"


def tool_paths(args):
    """Resolve the scanner's executables and trust files without changing PATH."""
    if not args.pqc_openssl:
        args.pqc_openssl = default_openssl()
    for attr in ("pqc_openssl", "pqc_ssh"):
        path = os.path.expanduser(getattr(args, attr))
        selected = shutil.which(path)
        setattr(args, attr, os.path.abspath(selected) if selected else path)
    for attr in ("pqc_ca_file", "pqc_known_hosts"):
        path = getattr(args, attr)
        if path:
            setattr(args, attr, os.path.abspath(os.path.expanduser(path)))


def save_private_report(path, value):
    """Write atomically. Use owner-only permissions on POSIX and inherited access controls on Windows."""
    dest = Path(path).expanduser()
    if dest.exists() and not dest.is_file():
        raise OSError(f"Expected a regular output file · {dest}")
    temp = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=dest.parent, delete=False
        ) as stream:
            temp = Path(stream.name)
            stream.write(value)
        temp.replace(dest)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def terminal_supports_color() -> bool:
    """Respect existing terminal capabilities. Never change console settings."""
    if not sys.stdout.isatty():
        return False
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        import msvcrt

        mode = ctypes.c_ulong()
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdout.fileno()))
        enabled = ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode))
        return bool(enabled and mode.value & 0x0004)
    except (OSError, ImportError, ValueError, AttributeError):
        return False


def configure_output():
    """Use UTF-8 for pipes and avoid encoding errors on legacy consoles."""
    for stream in (sys.stdout, sys.stderr):
        if not hasattr(stream, "reconfigure"):
            continue
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            pass


def first_match(pattern, output):
    match = re.search(pattern, output, re.M | re.I)
    return match.group(1).strip() if match else ""
