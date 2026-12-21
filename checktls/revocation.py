"""Present leaf revocation evidence without inferring checks from a combined status."""

from __future__ import annotations

from .model import RevocationResult

METHODS = {"stapling": "OCSP stapling", "ocsp": "Direct OCSP", "crl": "CRL"}


def skipped_revocation(reason):
    """Preserve a failed prerequisite separately from an unpublished method."""
    return RevocationResult(
        status="UNAVAILABLE",
        details=[reason],
        checks={
            name: [RevocationResult(status="NOT_CHECKED", details=[reason])] for name in METHODS
        },
    )


def restore_revocation(saved):
    """Allow a saved aggregate without method data. Never contact an issuer on replay."""
    if not saved:
        return None
    fields = dict(saved)
    groups = fields.pop("checks", {})
    return RevocationResult(
        **fields,
        checks={
            name: [RevocationResult(**item) for item in group] for name, group in groups.items()
        },
    )


def label(status):
    return status.replace("_", " ").capitalize()


def revocation_rows(result):
    """One row per source, explicitly distinguishing omission, failure and no data."""
    for key, method in METHODS.items():
        attempts = result.checks.get(key) if result else None
        if not attempts:
            status = "No record"
            message = "No method details saved. Repeat the check to collect them."
            published = "Unknown"
            if result and result.status == "OFF":
                status = published = "Off"
                message = "Revocation checks disabled"
            yield method, published, status, "–", "–", message
            continue
        for item in attempts:
            published = {True: "Yes", False: "No", None: "Unknown"}[item.available]
            parts = [item.uri] if item.uri else []
            if item.status == "GOOD":
                parts.append(
                    "Serial absent from verified list"
                    if key == "crl"
                    else "Verified response for this certificate"
                )
            elif item.status == "NOT_PROVIDED":
                parts.append("No responder URL" if key == "ocsp" else "No list URL")
            parts.extend(item.details)
            if item.revocation_time:
                parts.append("Revoked " + item.revocation_time)
            if item.revocation_reason:
                parts.append(item.revocation_reason)
            yield (
                method,
                published,
                label(item.status),
                item.this_update or "–",
                item.next_update or "–",
                " · ".join(parts) or "–",
            )


def revocation_issue(result, mode):
    """A missing method is neutral. A failed published method merits its own guidance."""
    if mode == "off" or result.status in ("OFF", "REVOKED"):
        return None
    failed = [
        name
        for name, group in result.checks.items()
        if name in METHODS
        and any(a.status in ("UNKNOWN", "UNAVAILABLE", "NOT_CHECKED") for a in group)
    ]
    if result.status == "GOOD" and not failed:
        return None
    if result.status == "NOT_PROVIDED":
        title = "No revocation source available"
        action = "Check the issuer's revocation policy. No OCSP or CRL URL and no stapled response were available."
    elif failed:
        affected = ", ".join(METHODS[name] for name in failed)
        title = (
            "Good via another source. Review "
            if result.status == "GOOD"
            else "Inconclusive checks for "
        ) + affected
        if any(a.status == "NOT_CHECKED" for group in result.checks.values() for a in group):
            action = "Check certificate trust and compare the leaf certificates returned to Python and OpenSSL."
        elif failed == ["ocsp"]:
            action = "Check access to the OCSP responder, its status for this certificate and the response dates."
        elif failed == ["crl"]:
            action = "Check the CRL URL, the issuer signature and the list's validity period."
        elif failed == ["stapling"]:
            action = "Check local OpenSSL support and the stapled response on the TLS listener."
        else:
            action = "Check the failed methods and their diagnostics in the revocation table."
    else:
        title = "Revocation status unavailable"
        action = "Check TLS trust, the issuer certificate and the revocation diagnostics."
    tone = "unknown" if mode == "hard" and result.status != "GOOD" else "warn"
    return (27, tone, "REVOCATION", title, action)
