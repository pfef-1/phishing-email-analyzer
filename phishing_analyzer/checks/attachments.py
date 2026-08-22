"""Attachment-based phishing indicators: dangerous file types and double extensions."""
from __future__ import annotations

import re

from ..findings import Finding, Severity
from ..parser import ParsedEmail

HIGH_RISK_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".msi", ".ps1", ".jar", ".hta",
}
MEDIUM_RISK_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".7z", ".iso", ".img", ".lnk",
}

DOUBLE_EXTENSION_RE = re.compile(r"\.\w{2,4}\.\w{2,5}$", re.IGNORECASE)


def _ext(filename: str) -> str:
    idx = filename.rfind(".")
    return filename[idx:].lower() if idx != -1 else ""


def check_dangerous_extensions(email: ParsedEmail) -> list[Finding]:
    findings = []
    for att in email.attachments:
        ext = _ext(att.filename)
        if ext in HIGH_RISK_EXTENSIONS:
            findings.append(
                Finding(
                    check="dangerous_attachment",
                    severity=Severity.CRITICAL,
                    message=f'Attachment "{att.filename}" is a high-risk executable/script type ({ext})',
                    detail=f"content_type={att.content_type} sha256={att.sha256}",
                )
            )
        elif ext in MEDIUM_RISK_EXTENSIONS:
            findings.append(
                Finding(
                    check="dangerous_attachment",
                    severity=Severity.MEDIUM,
                    message=f'Attachment "{att.filename}" is a macro-capable or archive type ({ext})',
                    detail=f"content_type={att.content_type} sha256={att.sha256}",
                )
            )
    return findings


def check_double_extensions(email: ParsedEmail) -> list[Finding]:
    findings = []
    for att in email.attachments:
        if DOUBLE_EXTENSION_RE.search(att.filename):
            findings.append(
                Finding(
                    check="double_extension",
                    severity=Severity.HIGH,
                    message=f'Attachment "{att.filename}" uses a double extension to disguise its real type',
                    detail=f"content_type={att.content_type} sha256={att.sha256}",
                )
            )
    return findings


CHECKS = [
    check_dangerous_extensions,
    check_double_extensions,
]
