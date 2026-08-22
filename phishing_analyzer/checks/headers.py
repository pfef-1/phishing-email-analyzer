"""Header-based phishing indicators: auth results, Reply-To mismatches, Received-chain anomalies."""
from __future__ import annotations

import re

from ..findings import Finding, Severity
from ..parser import ParsedEmail

_AUTH_RESULT_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", re.IGNORECASE)


def _domain_of(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip() if "@" in addr else ""


def check_auth_results(email: ParsedEmail) -> list[Finding]:
    """Look at Authentication-Results for SPF/DKIM/DMARC pass/fail."""
    findings: list[Finding] = []

    if not email.auth_results_headers:
        findings.append(
            Finding(
                check="auth_results",
                severity=Severity.MEDIUM,
                message="No Authentication-Results header found",
                detail="Message either bypassed the receiving mail server's auth checks "
                "or the header was stripped/forged. Treat SPF/DKIM/DMARC as unverified.",
            )
        )
        return findings

    combined = " ".join(email.auth_results_headers)
    results = {m.group(1).lower(): m.group(2).lower() for m in _AUTH_RESULT_RE.finditer(combined)}

    for mechanism in ("spf", "dkim", "dmarc"):
        result = results.get(mechanism)
        if result is None:
            continue
        if result in ("fail", "softfail", "permerror"):
            findings.append(
                Finding(
                    check="auth_results",
                    severity=Severity.HIGH,
                    message=f"{mechanism.upper()} check failed ({result})",
                    detail=combined,
                )
            )
        elif result == "none":
            findings.append(
                Finding(
                    check="auth_results",
                    severity=Severity.MEDIUM,
                    message=f"{mechanism.upper()} not evaluated (none)",
                    detail=combined,
                )
            )

    return findings


def check_reply_to_mismatch(email: ParsedEmail) -> list[Finding]:
    """Flag when Reply-To silently redirects responses to a different domain than From."""
    if not email.reply_to_addr:
        return []

    from_domain = _domain_of(email.from_addr)
    reply_domain = _domain_of(email.reply_to_addr)

    if from_domain and reply_domain and from_domain != reply_domain:
        return [
            Finding(
                check="reply_to_mismatch",
                severity=Severity.HIGH,
                message=f"Reply-To domain ({reply_domain}) differs from From domain ({from_domain})",
                detail=f"From: {email.from_addr}  Reply-To: {email.reply_to_addr}",
            )
        ]
    return []


def check_display_name_spoofing(email: ParsedEmail) -> list[Finding]:
    """Flag when the friendly display name contains an email/domain that doesn't match the real From address."""
    findings: list[Finding] = []
    display = email.from_display or ""
    from_domain = _domain_of(email.from_addr)

    embedded = re.search(r"[\w.+-]+@([\w.-]+\.\w+)", display)
    if embedded:
        embedded_domain = embedded.group(1).lower()
        if from_domain and embedded_domain != from_domain:
            findings.append(
                Finding(
                    check="display_name_spoofing",
                    severity=Severity.HIGH,
                    message="Display name contains a different domain than the actual sender address",
                    detail=f'Display name: "{display}"  Actual From: {email.from_addr}',
                )
            )

    known_brands = ("paypal", "microsoft", "apple", "amazon", "google", "bank", "irs", "docusign")
    display_lower = display.lower()
    for brand in known_brands:
        if brand in display_lower and brand not in from_domain:
            findings.append(
                Finding(
                    check="display_name_spoofing",
                    severity=Severity.MEDIUM,
                    message=f'Display name references "{brand}" but sending domain is "{from_domain}"',
                    detail=f'Display name: "{display}"  Actual From: {email.from_addr}',
                )
            )
            break

    return findings


def check_received_chain(email: ParsedEmail) -> list[Finding]:
    """Sanity-check the Received header chain for obvious gaps or a suspiciously short hop count."""
    findings: list[Finding] = []
    hops = email.received_headers

    if not hops:
        findings.append(
            Finding(
                check="received_chain",
                severity=Severity.MEDIUM,
                message="No Received headers present",
                detail="Legitimate mail almost always passes through at least one relay; "
                "a missing chain can indicate direct injection or a stripped/forged header.",
            )
        )
    elif len(hops) == 1:
        findings.append(
            Finding(
                check="received_chain",
                severity=Severity.LOW,
                message="Only a single Received hop found",
                detail="Unusually short delivery chain for a typical inbound email.",
            )
        )

    return findings


CHECKS = [
    check_auth_results,
    check_reply_to_mismatch,
    check_display_name_spoofing,
    check_received_chain,
]
