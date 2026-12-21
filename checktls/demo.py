"""Synthetic measurements for the offline walkthrough and regression tests."""

from __future__ import annotations

from .model import HostResult, LocalResult, RevocationResult, TestsslResult
from .probes import pq_category
from .web import H2_ONLY, NORMAL


def _demo_revocation(index):
    """Two single-method profiles and a service with a stapled response."""
    checks = {}
    for method, uri, enabled in (
        ("stapling", None, index == 1),
        ("ocsp", "https://ocsp.example/", index != 2),
        ("crl", "https://ca.example/list.crl", index == 2),
    ):
        if enabled:
            item = RevocationResult(
                status="GOOD",
                uri=uri,
                available=True,
                this_update="2026-12-20 18:00:00 UTC",
                next_update="2026-12-23 18:00:00 UTC",
            )
        elif method == "stapling":
            item = RevocationResult(
                status="ABSENT", available=False, details=["No stapled OCSP response sent"]
            )
        else:
            item = RevocationResult(status="NOT_PROVIDED", available=False)
        checks[method] = [item]
    return RevocationResult(status="GOOD", checks=checks)


def example_report(args):
    """Synthetic fixtures run through the actual decision logic. No network or clients."""

    def entry(n, name, proto, default, pq, signature, *, leaf="P-384", issuer="P-384"):
        verified = bool(default)
        chain = (
            [
                dict(
                    role="leaf",
                    curve=leaf,
                    public_key="id-ecPublicKey",
                    subject="CN=" + name,
                    is_ca=False,
                ),
                dict(
                    role="intermediate",
                    curve=issuer,
                    public_key="id-ecPublicKey",
                    subject="CN=Demo Issuer",
                    is_ca=True,
                ),
            ]
            if proto == "TLS" and default
            else []
        )
        path = (
            dict(
                status="verified",
                chain=chain
                + [
                    dict(
                        role="root",
                        curve="P-384",
                        is_ca=True,
                        public_key="id-ecPublicKey",
                        subject="CN=Demo Root",
                    )
                ],
                trust_source="Demo",
            )
            if chain
            else {}
        )
        d = dict(
            complete=verified,
            verified=verified,
            group=default,
            signature=signature,
            cipher="TLS_AES_256_GCM_SHA384" if proto == "TLS" else "",
            chain=chain,
            verified_path=path,
            protocol="TLSv1.3" if proto == "TLS" else "SSH",
            diagnostic="" if default else "timeout",
        )
        return dict(
            host=name,
            port=443 if proto == "TLS" else 22,
            protocol=proto,
            address="192.0.2." + str(n),
            default=pq_category(proto, default),
            default_probe=d,
            diagnostic=d["diagnostic"],
            passed=bool(pq),
            verified_groups=pq,
            pq_identity_verified=bool(pq),
            policy_identity_verified=bool(pq),
            successful_groups=pq,
            support="ML-KEM" if pq else "NOT_PROVEN" if default else "UNKNOWN",
            pq_candidates=["X25519MLKEM768"] if proto == "TLS" else ["mlkem768x25519-sha256"],
            forced_probes={}
            if pq or not default
            else {
                "X25519MLKEM768": dict(complete=False, return_code=1, diagnostic="alert number 40")
            },
            fallback="YES" if default == "X25519" else "NOT_PROVEN",
            authentication="CLASSICAL_OBSERVED" if default else "UNKNOWN",
            p256_kex="NOT_PROVEN" if default else "UNKNOWN",
            p256_hostkey="NOT_PROVEN" if default else "UNKNOWN",
        )

    hybrid = "X25519MLKEM768"
    ssh = "mlkem768x25519-sha256"
    data = [
        entry(
            10,
            "web.example",
            "TLS",
            hybrid,
            [hybrid],
            "ecdsa_secp256r1_sha256",
            leaf="P-256",
            issuer="P-256",
        ),
        entry(10, "web.example", "TLS", "X25519", [hybrid], "ecdsa_secp384r1_sha384"),
        entry(12, "archive.example", "TLS", "X25519", [], "ecdsa_secp384r1_sha384"),
        entry(10, "web.example", "SSH", ssh, [ssh], "ssh-ed25519"),
        entry(14, "vpn.example", "SSH", "", [], ""),
    ]
    data[1].update(port=995, service_type="POP3S")
    data[4]["address"] = "2001:db8::14"
    data[1]["forced_probes"][hybrid] = dict(data[1]["default_probe"], group=hybrid)
    data[3]["default_probe"]["fingerprint"] = "SHA256:ExampleValue"
    data[4]["fallback"] = "UNKNOWN"

    def web_response(offer, selected, status):
        h2 = selected == "h2"
        return dict(
            offered=list(offer),
            selected=selected,
            tls="TLSv1.3",
            verified=True,
            settings=h2,
            head=True,
            status=status,
            http_version="2" if h2 else "1.1",
            error="",
        )

    baseline = []
    for r in data[:3]:
        local_result = LocalResult(
            r["host"],
            r["port"],
            cname="edge.example" if r["host"] == "web.example" else "-",
            ping=not args.no_ping and r["host"] == "web.example",
            common_name=r["host"],
            sans=[r["host"], "www.example"] if r["host"] == "web.example" else [r["host"]],
            dns=True,
            tcp=True,
            verified=True,
            date_valid=True,
            http_detected=True if r["port"] == 443 else None,
            addresses=[r["address"]],
            issuer="CN=Demo Issuer",
            tls_version="TLSv1.3",
            cipher="TLS_AES_256_GCM_SHA384",
            not_before="2026-11-20",
            not_after="2027-02-18",
            days_left=64,
            revocation=_demo_revocation(len(baseline))
            if args.revocation != "off"
            else RevocationResult(),
        )
        if r["port"] == 443 and not args.no_http and args.http_mode != "no":
            local_result.web[r["address"]] = (
                [web_response(NORMAL, "h2", 200)]
                if r["host"] == "web.example"
                else [web_response(NORMAL, "http/1.1", 403), web_response(H2_ONLY, "h2", 403)]
            )
        else:
            local_result.http_detected = None
        baseline.append(
            HostResult(
                local_result,
                TestsslResult("rating", grades=["A+"], worst_grade="A+", return_code=0),
            )
        )
    return baseline, data, ["Synthetic data · no network connections"]


# The presentation filter never changes which handshakes are attempted.
