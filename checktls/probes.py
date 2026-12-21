"""Observe TLS and SSH handshakes and classify negotiated algorithms."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .p256free import allowed_groups, allowed_signatures, p256_free_status
from .runtime import first_match, plain_text, resolve_addresses, run_command
from .trust import inspect_tls_certificates, inspect_verified_path

TLS_PQ_GROUPS = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM768",
    "MLKEM1024",
    "MLKEM512",
)
# Hybrid ML-KEM key exchanges; only probe client-supported names.
SSH_MLKEM_KEX = ("mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384")
SSH_SNTRUP_KEX = ("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com")
SSH_PQ_KEX = SSH_MLKEM_KEX + SSH_SNTRUP_KEX
SSH_PQ_SIGS = (
    "ssh-mldsa44-ed25519",
    "ssh-mldsa44-ed25519-cert",
    "ssh-mldsa44-ed25519@openssh.com",
    "ssh-mldsa44-ed25519-cert-v01@openssh.com",
)
TLS_PQ_SIGS = ("mldsa44", "mldsa65", "mldsa87")


def pq_command(command, timeout):
    """Keep diagnostics, including partial output from a timed-out SSH probe."""
    env = dict(os.environ, LC_ALL="C")
    try:
        p = run_command(command, timeout=timeout, input_text="", env=env)
        return p.returncode, p.stdout + "\n" + p.stderr, None
    except subprocess.TimeoutExpired as e:

        def decode(value):
            return value.decode(errors="replace") if isinstance(value, bytes) else (value or "")

        return None, decode(e.stdout) + "\n" + decode(e.stderr), "timeout"
    except (OSError, UnicodeError, ValueError) as e:
        return None, "", str(e)


def pq_list(command, timeout):
    rc, out, error = pq_command(command, timeout)
    return set(re.split(r"[:\s,]+", out.lower().strip())) - {""} if rc == 0 else set()


def pq_is_signature(name):
    return bool(re.search(r"(?i)\b(?:ml[-_]?dsa[-_]?(?:44|65|87)|slh[-_]?dsa)", name))


def pq_is_p256_group(name):
    # A hybrid that includes P-256 and ML-KEM is not plain P-256.
    return (name or "").lower() in (
        "p-256",
        "prime256v1",
        "secp256r1",
        "nistp256",
        "ecdh-sha2-nistp256",
    )


def pq_is_p256_hostkey(name):
    return bool(
        re.fullmatch(
            r"(?:(?:webauthn-)?sk-)?ecdsa-sha2-nistp256"
            r"(?:-cert-v01)?(?:@openssh\.com)?",
            name or "",
            re.I,
        )
    )


def pq_tls_group(out):
    group = first_match(r"^Negotiated TLS1\.3 group:[ \t]*(\S+)", out)
    if not group or group == "<NULL>":
        # OpenSSL also prints "Peer Temp Key: ECDH, prime256v1, 256 bits".
        temp = first_match(r"^(?:Peer|Server) Temp Key:[ \t]*([^\r\n]+)", out)
        parts = [part.strip() for part in temp.split(",")]
        group = (
            parts[1]
            if parts[0].lower() == "ecdh"
            and len(parts) >= 2
            and not re.match(r"^\d+\s+bits?", parts[1])
            else parts[0]
        )
    if pq_is_p256_group(group):
        return "P-256"
    return {"secp384r1": "P-384", "secp521r1": "P-521"}.get(group.lower(), group)


def pq_tls_probe(host, address, port, args, groups=None, sigs=None, tls12=False):
    import ipaddress

    endpoint = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    cmd = [args.pqc_openssl, "s_client", "-connect", endpoint, "-showcerts"]
    try:
        ipaddress.ip_address(host)
        cmd += ["-verify_ip", host]
    except ValueError:
        cmd += ["-servername", host, "-verify_hostname", host]
    if args.pqc_ca_file:
        cmd += ["-CAfile", args.pqc_ca_file]
    if groups:
        cmd += ["-tls1_2" if tls12 else "-tls1_3", "-groups", ":".join(groups)]
        if tls12:
            # Exclude static RSA/DHE when trying to demonstrate ECDHE.
            cmd += ["-cipher", "kECDHE:!aNULL:!eNULL:!PSK"]
    if sigs:
        cmd += ["-sigalgs", ":".join(sigs)]
    rc, out, error = pq_command(cmd, args.pqc_timeout)
    group = pq_tls_group(out)
    protocol = first_match(r"^[ \t]*Protocol[ \t]*:[ \t]*(\S+)", out) or first_match(
        r"^New, (TLSv[^,]+),", out
    )
    cipher = first_match(r"^New,\s*TLSv[^,]+,\s*Cipher is (\S+)", out) or first_match(
        r"^\s*Cipher\s*:\s*(\S+)", out
    )
    signature = first_match(r"^Peer signature type:[ \t]*([^\r\n]+)", out)
    verified = bool(re.search(r"^\s*Verify return code:\s*0\s*\(ok\)", out, re.M))
    # Partial exchanges may show a group and even a successful verify code.
    complete = (
        rc == 0
        and bool(re.search(r"^New,\s*TLSv[^,]+,\s*Cipher is \S+", out, re.M))
        and bool(cipher and cipher not in ("0000", "(NONE)"))
    )
    chain = inspect_tls_certificates(out, args) if complete else []
    # A changed offer can select a different certificate. Verify this exact path.
    verified_path = inspect_verified_path(out, args, host) if complete else {}
    diagnostic = ""
    if not complete or not verified:
        diagnostic = (
            error
            or " | ".join(
                line.strip()
                for line in out.splitlines()
                if re.search(
                    r"error:|alert|no shared|verify error|verify return code:[ \t]*[1-9]|errno=|connect:|unknown option|cannot open|cannot be set|call to .*failed|use -help",
                    line,
                    re.I,
                )
            )[-600:]
            or f"handshake/verification not confirmed (exit {rc})"
        )
    return dict(
        complete=complete,
        group=group,
        protocol=protocol,
        cipher=cipher,
        signature=signature,
        verified=verified and complete,
        chain=chain,
        verified_path=verified_path,
        diagnostic=diagnostic,
        return_code=rc,
    )


def ssh_path_option(path: Path) -> str:
    """Quote a filename for OpenSSH's own option parser, including on Windows."""
    value = path.as_posix()
    if "\n" in value or "\r" in value or "${" in value:
        raise ValueError("SSH trust file paths must not contain line breaks or variable expansions")
    value = value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{value}"'


def pq_ssh_probe(host, address, port, args, kex=None, hostkeys=None):
    """Isolate configuration and keys. No passwords, agent, commands, or forwarding."""
    with tempfile.TemporaryDirectory(prefix="pqc-ssh-") as directory:
        folder = Path(directory)
        empty = folder / "empty"
        empty.touch()
        known = (
            Path(args.pqc_known_hosts).expanduser().absolute()
            if args.pqc_known_hosts
            else folder / "known_hosts"
        )
        options = {
            "BatchMode": "yes",
            "PreferredAuthentications": "none",
            "PubkeyAuthentication": "no",
            "PasswordAuthentication": "no",
            "KbdInteractiveAuthentication": "no",
            "GSSAPIAuthentication": "no",
            "HostbasedAuthentication": "no",
            "IdentityAgent": "none",
            "ForwardAgent": "no",
            "ClearAllForwardings": "yes",
            "ControlMaster": "no",
            "ControlPath": "none",
            "UpdateHostKeys": "no",
            "VerifyHostKeyDNS": "no",
            "StrictHostKeyChecking": "yes" if args.pqc_known_hosts else "accept-new",
            "UserKnownHostsFile": ssh_path_option(known),
            "GlobalKnownHostsFile": ssh_path_option(empty),
            "HostKeyAlias": host if port == 22 else f"[{host}]:{port}",
            "ConnectTimeout": str(args.pqc_timeout),
            "ConnectionAttempts": "1",
        }
        if kex:
            options["KexAlgorithms"] = ",".join(kex)
        if hostkeys:
            options["HostKeyAlgorithms"] = ",".join(hostkeys)
        cmd = [
            args.pqc_ssh,
            "-F",
            str(empty),
            "-vv",
            "-N",
            "-T",
            "-p",
            str(port),
            "-l",
            args.pqc_ssh_user,
        ]
        for key, value in options.items():
            cmd += ["-o", f"{key}={value}"]
        rc, out, error = pq_command(cmd + ["--", address], args.pqc_timeout + 2)
    group = first_match(r"^debug1: kex: algorithm:\s*(\S+)", out)
    signature = first_match(r"^debug1: kex: host key algorithm:\s*(\S+)", out)
    complete = bool(re.search(r"^debug1: SSH2_MSG_NEWKEYS received\s*$", out, re.M))
    fingerprint = first_match(
        r"^debug1: Server host (?:key|certificate): \S+ (SHA256:[A-Za-z0-9+/=]+)", out
    )
    # Read the peer's initial proposal only. A subsequent rekey can include
    # the local proposal again, which must never be mistaken for a peer offer.
    server = re.search(r"^debug2: peer server KEXINIT proposal\s*$", out, re.M)
    offer = (
        re.split(
            r"^debug[12]: (?:local client|peer server) KEXINIT proposal",
            out[server.end() :],
            maxsplit=1,
            flags=re.M,
        )[0]
        if server
        else ""
    )
    offered_kex = list(
        filter(None, first_match(r"^debug2: KEX algorithms:[ \t]*([^\r\n]+)", offer).split(","))
    )
    offered_hostkeys = list(
        filter(
            None, first_match(r"^debug2: host key algorithms:[ \t]*([^\r\n]+)", offer).split(",")
        )
    )
    diagnostic = "" if complete else (error or " | ".join(out.strip().splitlines()[-4:])[-600:])
    return dict(
        complete=complete,
        group=group,
        signature=signature,
        verified=bool(args.pqc_known_hosts and complete),
        offered_kex=offered_kex,
        offered_hostkeys=offered_hostkeys,
        fingerprint=fingerprint,
        diagnostic=diagnostic,
        return_code=rc,
    )


def pq_category(protocol, group):
    name = (group or "").lower()
    if protocol == "TLS" and name in {s.lower() for s in TLS_PQ_GROUPS}:
        return "ML-KEM"
    if protocol == "SSH" and name in SSH_MLKEM_KEX:
        return "ML-KEM"
    if protocol == "SSH" and name in SSH_SNTRUP_KEX:
        return "SNTRUP"
    if (
        pq_is_p256_group(name)
        or name
        in (
            "x25519",
            "x448",
            "p-256",
            "p-384",
            "p-521",
            "dh",
            "ecdh",
            "rsa",
            "secp256r1",
            "secp384r1",
            "secp521r1",
        )
        or re.fullmatch(
            r"(?:curve25519-sha256(?:@libssh\.org)?|curve448-sha512|ecdh-sha2-nistp(?:256|384|521)|diffie-hellman-[a-z0-9-]+|ffdhe[0-9]+|brainpoolp[0-9]+r1(?:tls13)?)",
            name,
        )
    ):
        return "CLASSICAL"
    return "UNKNOWN"


def pq_ssh_auth_status(probe):
    if not probe["verified"]:
        return "PQ_SIG_UNVERIFIED"
    # A hybrid host certificate may still rely on a classical CA signature.
    if "-cert" in probe["signature"].lower():
        return "PQ_SIG_CHAIN_REVIEW"
    return "PQ_SIG_PINNED"


def pq_is_transport_error(probe):
    if probe["complete"]:
        return False
    return probe.get("return_code") is None or bool(
        re.search(
            r"connection refused|timed out|no route to host|network is unreachable|"
            r"connect:errno=|host key verification failed|remote host identification has changed",
            probe.get("diagnostic", ""),
            re.I,
        )
    )


def pq_p256_status(default, observations, field, predicate, offers, attempted):
    if default["complete"] and predicate(default.get(field)):
        return "DEFAULT"
    if any(p["complete"] and predicate(p.get(field)) for p in observations):
        return "CONFIRMED"
    if any(predicate(name) for name in offers):
        return "OFFERED"
    if (offers or attempted) and any(p["complete"] for p in observations):
        return "NOT_PROVEN"
    return "UNKNOWN"


@dataclass(frozen=True)
class _ClientAlgorithms:
    """Client capabilities filtered to the test suite for one protocol."""

    groups: set[str]
    candidates: list[str]
    signatures: list[str]
    classical: list[str]
    host_keys: set[str]
    tls_signatures: set[str]


def _client_algorithms(protocol, capabilities):
    tls = protocol == "TLS"
    if tls:
        groups = capabilities["tls_groups"]
        candidates = [g for g in TLS_PQ_GROUPS if g.lower() in groups]
        signatures = [s for s in TLS_PQ_SIGS if s in capabilities["tls_sigs"]]
        classical = [
            g for g in ("X25519", "secp256r1", "secp384r1", "ffdhe2048") if g.lower() in groups
        ]
    else:
        groups = capabilities["ssh_kex"]
        candidates = [g for g in SSH_PQ_KEX if g in groups]
        signatures = [s for s in SSH_PQ_SIGS if s in capabilities["ssh_keys"]]
        classical = [
            g
            for g in (
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ecdh-sha2-nistp256",
                "diffie-hellman-group14-sha256",
            )
            if g in groups
        ]
    return _ClientAlgorithms(
        groups,
        candidates,
        signatures,
        classical,
        capabilities.get("ssh_keys", set()),
        capabilities.get("tls_sigs", set()),
    )


def _skipped(reason):
    return dict(skipped=True, complete=False, verified=False, diagnostic=reason)


def _p256_free_probe(host, address, port, args, algorithms, *, classical=False):
    """Make one constrained handshake. Never mix classical and PQ group offers."""
    groups = allowed_groups(algorithms.groups, classical=classical)
    signatures = allowed_signatures(algorithms.tls_signatures)
    if not groups:
        kind = "classical" if classical else "PQ"
        return _skipped(f"Local TLS client lists no supported {kind} group without P-256")
    if not signatures:
        return _skipped("Local TLS client lists no recognized signature scheme without P-256")
    result = pq_tls_probe(host, address, port, args, groups, signatures)
    return dict(result, requested_groups=groups, requested_signatures=signatures)


def _without_p256(host, address, port, args, algorithms, attempts):
    """Only try a classical alternative if no verified P-256-free path is known."""
    automatic = attempts[0]
    if pq_is_transport_error(automatic):
        reason = "Initial connection or local client failed"
        return _skipped(reason), _skipped(reason)
    tls13_seen = any(p.get("protocol") == "TLSv1.3" and p["complete"] for p in attempts)
    reason = "TLS 1.3 rejected (alert 70)"

    def rejected(p):
        return re.search(r"\balert(?: number)?\s+70\b", p.get("diagnostic") or "", re.I)

    if not tls13_seen and any(rejected(p) for p in attempts):
        return _skipped(reason), _skipped(reason)
    pq = _p256_free_probe(host, address, port, args, algorithms)
    if any(p256_free_status(p)[0] == "Yes" for p in [*attempts, pq]):
        return pq, _skipped("A verified connection without P-256 already succeeded")
    if not tls13_seen and rejected(pq):
        return pq, _skipped(reason)
    if not automatic["complete"] or (not pq.get("skipped") and pq_is_transport_error(pq)):
        return pq, _skipped("Previous connection failed")
    classical = _p256_free_probe(host, address, port, args, algorithms, classical=True)
    return pq, classical


def pq_scan_endpoint(protocol, host, port, args, capabilities):
    """Return a separate assessment for each address selected for this service."""
    algorithms = _client_algorithms(protocol, capabilities)
    try:
        addresses = getattr(args, "addresses", {}).get((host, port)) if protocol == "TLS" else None
        if addresses is None:
            addresses = resolve_addresses(host, port)
    except (OSError, UnicodeError) as e:
        addresses = []
        dns_error = str(e)
    else:
        dns_error = "no resolved address"
    if args.one_address:
        addresses = addresses[:1]
    if not addresses:
        constrained = protocol == "TLS" and getattr(args, "test_without_p256", False)
        return [
            dict(
                protocol=protocol,
                host=host,
                port=port,
                address="-",
                support="UNKNOWN",
                default="UNKNOWN",
                authentication="UNKNOWN",
                fallback="UNKNOWN",
                pq_candidates=algorithms.candidates,
                p256_probes={},
                p256_kex="UNKNOWN",
                p256_hostkey="UNKNOWN",
                p256_hybrid=False,
                verified_groups=[],
                policy_identity_verified=False,
                pq_identity_verified=False,
                successful_groups=[],
                forced_probes={},
                diagnostic=dns_error,
                p256_free_probe=_skipped("No resolved address") if constrained else None,
                classical_free_probe=_skipped("No resolved address") if constrained else None,
                passed=False,
            )
        ]
    return [
        _probe_address(protocol, host, port, address, args, algorithms) for address in addresses
    ]


def _probe_address(protocol, host, port, address, args, algorithms):
    """All observations below belong to this address, including fallback trials."""
    tls = protocol == "TLS"
    if args.progress:
        print(f"[PQC {protocol}] {host}:{port} ({address})", file=sys.stderr)

    def probe(kex=None, sigs=None):
        fn = pq_tls_probe if tls else pq_ssh_probe
        return fn(host, address, port, args, kex, sigs)

    default = probe()
    retry = not pq_is_transport_error(default)
    offers = default.get("offered_kex", [])
    offered_keys = default.get("offered_hostkeys", [])
    # Restrict further SSH requests to algorithms both peers actually list.
    # A server offer alone is never credited as a successful handshake.
    forced = {}
    if retry:
        for group in algorithms.candidates:
            if offers and group not in offers:
                continue
            if not tls and default["complete"] and group == default["group"]:
                continue
            forced[group] = probe([group])
    successes, verified = [], []

    def remember(p, expected=None):
        if not p or not p["complete"]:
            return
        group = p["group"]
        if expected and group.lower() != expected.lower():
            return
        if pq_category(protocol, group) in ("ML-KEM", "SNTRUP"):
            if group not in successes:
                successes.append(group)
            if p["verified"] and group not in verified:
                verified.append(group)

    remember(default)
    for group, p in forced.items():
        remember(p, group)
    p256 = {}
    if retry and tls:
        # Probe both versions separately: enabling the curve in one does
        # not imply anything about the other. Name support is version-specific.
        name = next(
            (g for g in ("secp256r1", "prime256v1", "P-256") if g.lower() in algorithms.groups),
            "P-256",
        )
        for key, version in (("tls13", "TLSv1.3"), ("tls12", "TLSv1.2")):
            if (
                default["complete"]
                and default["protocol"] == version
                and pq_is_p256_group(default["group"])
            ):
                continue
            p256[key] = pq_tls_probe(host, address, port, args, [name], tls12=(key == "tls12"))
    elif retry:
        if (
            "ecdh-sha2-nistp256" in algorithms.groups
            and (not offers or "ecdh-sha2-nistp256" in offers)
            and not (default["complete"] and pq_is_p256_group(default["group"]))
        ):
            p256["ssh_kex"] = probe(["ecdh-sha2-nistp256"])
        hostkeys = sorted(
            s
            for s in algorithms.host_keys
            if pq_is_p256_hostkey(s) and (not offered_keys or s in offered_keys)
        )
        if hostkeys and not any(
            p["complete"] and pq_is_p256_hostkey(p["signature"])
            for p in [default, *forced.values(), *p256.values()]
        ):
            p256["ssh_hostkey"] = probe(None, hostkeys)
            remember(p256["ssh_hostkey"])

    def is_classical(p):
        return p and p["complete"] and pq_category(protocol, p["group"]) == "CLASSICAL"

    fallback_probe = None
    choices = [g for g in algorithms.classical if not offers or g in offers]
    witnessed = any(is_classical(p) for p in [default, *p256.values()])
    if retry and choices and not witnessed:
        fallback_probe = probe(choices)
    fallback = (
        "YES"
        if witnessed or is_classical(fallback_probe)
        else "NOT_PROVEN"
        if fallback_probe or offers
        else "UNKNOWN"
    )
    # Test PQ signature and PQ exchange in one handshake. Do not conflate
    # two separate successes, or a certificate signature and the peer key.
    pq_auth = None
    auth_choices = [s for s in algorithms.signatures if not offered_keys or s in offered_keys]
    if successes and auth_choices:
        selected = next(
            (g for g in successes if pq_category(protocol, g) == "ML-KEM"), successes[0]
        )
        pq_auth = probe([selected], auth_choices)
        remember(pq_auth, selected)
    observations = [
        p for p in (default, *forced.values(), *p256.values(), fallback_probe, pq_auth) if p
    ]
    restricted = classical_free = None
    if tls and getattr(args, "test_without_p256", False):
        restricted, classical_free = _without_p256(
            host, address, port, args, algorithms, observations
        )
        if is_classical(classical_free):
            fallback = "YES"
        if restricted.get("complete") and restricted["group"].lower() in {
            g.lower() for g in restricted["requested_groups"]
        }:
            remember(restricted)
    authentication = "UNKNOWN"
    if (
        pq_auth
        and pq_auth["complete"]
        and pq_auth["group"].lower() == selected.lower()
        and pq_is_signature(pq_auth["signature"])
    ):
        if tls:
            chain = pq_auth["chain"]
            authentication = (
                "PQ_SIG_CHAIN_REVIEW"
                if pq_auth["verified"]
                and chain
                and all(
                    pq_is_signature(c["public_key"]) and pq_is_signature(c["issuer_signature"])
                    for c in chain
                )
                else "PQ_SIG_CHAIN_NOT_PROVEN"
            )
        else:
            authentication = pq_ssh_auth_status(pq_auth)
    elif default["complete"] and default["signature"]:
        if pq_is_signature(default["signature"]):
            authentication = "PQ_SIG_CHAIN_REVIEW" if tls else pq_ssh_auth_status(default)
        elif re.search(r"(?i)rsa|ecdsa|ed25519|ed448|dsa", default["signature"]):
            authentication = "CLASSICAL_OBSERVED"

    kex_trials = [p for k, p in p256.items() if k != "ssh_hostkey"]
    tested = bool(kex_trials) and all(
        not pq_is_transport_error(p)
        and not re.search(
            r"unknown option|cannot be set|call to .*failed|use -help|invalid command|unknown group",
            p.get("diagnostic", ""),
            re.I,
        )
        for p in kex_trials
    )
    kex_status = pq_p256_status(default, observations, "group", pq_is_p256_group, offers, tested)
    key_status = (
        "UNKNOWN"
        if tls
        else pq_p256_status(
            default,
            observations,
            "signature",
            pq_is_p256_hostkey,
            offered_keys,
            "ssh_hostkey" in p256,
        )
    )
    nist = any(pq_category(protocol, g) == "ML-KEM" for g in successes)
    support = (
        "ML-KEM"
        if nist
        else "SNTRUP"
        if successes
        else "NOT_PROVEN"
        if algorithms.candidates and default["complete"]
        else "UNKNOWN"
    )
    passed = nist if args.pqc_policy == "nist" else bool(successes)
    identity = (
        any(pq_category(protocol, g) == "ML-KEM" for g in verified)
        if args.pqc_policy == "nist"
        else bool(verified)
    )
    return dict(
        protocol=protocol,
        host=host,
        port=port,
        address=address,
        support=support,
        default=pq_category(protocol, default["group"]) if default["complete"] else "UNKNOWN",
        authentication=authentication,
        fallback=fallback,
        pq_candidates=algorithms.candidates,
        successful_groups=successes,
        default_probe=default,
        forced_probes=forced,
        classical_probe=fallback_probe,
        pq_auth_probe=pq_auth,
        p256_free_probe=restricted,
        classical_free_probe=classical_free,
        p256_probes=p256,
        p256_kex=kex_status,
        p256_hostkey=key_status,
        p256_hybrid=any(
            g.lower() in ("secp256r1mlkem768", "mlkem768nistp256-sha256") for g in successes
        ),
        diagnostic=default["diagnostic"]
        or (
            "client has no recognized PQ KEX" if not algorithms.candidates and not successes else ""
        ),
        verified_groups=verified,
        pq_identity_verified=bool(verified),
        policy_identity_verified=identity,
        passed=passed,
    )


def read_clients(args, tls, ssh):
    """Collect local capabilities without assuming any particular software version."""
    caps, labels = {}, []
    args.client_versions = {}

    def inspect(name, path, flag, queries):
        rc, output, error = pq_command([path, flag], args.pqc_timeout)
        version = output.strip().splitlines()
        args.client_versions[name] = version[0] if rc == 0 and version else ""
        if rc == 0 and version:
            description = version[0]
        else:
            description = "unavailable"
            if error:
                description += " · " + error
        labels.append(plain_text(f"{name}  {path}  ·  {description}"))
        for key, options, candidates, title in queries:
            available = pq_list([path, *options], args.pqc_timeout) if rc == 0 else set()
            caps[key] = available
            matches = [value for value in candidates if value.lower() in available]
            result = ", ".join(matches) or "none detected"
            labels.append(f"{name} · {title}  {result}")

    if tls:
        inspect(
            "TLS",
            args.pqc_openssl,
            "version",
            [
                (
                    "tls_groups",
                    ["list", "-tls1_3", "-tls-groups"],
                    TLS_PQ_GROUPS,
                    "Local PQ groups",
                ),
                ("tls_sigs", ["list", "-tls-signature-algorithms"], TLS_PQ_SIGS, "PQ signatures"),
            ],
        )
    if ssh:
        inspect(
            "SSH",
            args.pqc_ssh,
            "-V",
            [
                ("ssh_kex", ["-Q", "kex"], SSH_PQ_KEX, "Local PQ exchanges"),
                ("ssh_keys", ["-Q", "HostKeyAlgorithms"], SSH_PQ_SIGS, "PQ host keys"),
            ],
        )
    return caps, labels
