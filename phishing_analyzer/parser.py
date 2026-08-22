"""Parse a raw .eml file into a structured representation we can run checks against."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr

URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size_bytes: int
    sha256: str


@dataclass
class ParsedEmail:
    raw: EmailMessage
    subject: str
    from_addr: str
    from_display: str
    reply_to_addr: str
    to_addrs: list[str]
    received_headers: list[str]
    auth_results_headers: list[str]
    body_text: str
    body_html: str
    urls: list[str]
    attachments: list[Attachment]

    def header(self, name: str) -> str | None:
        return self.raw.get(name)


def _extract_body(msg: EmailMessage) -> tuple[str, str]:
    text_parts, html_parts = [], []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            if ctype == "text/plain":
                text_parts.append(part.get_content())
            elif ctype == "text/html":
                html_parts.append(part.get_content())
    else:
        ctype = msg.get_content_type()
        if ctype == "text/plain":
            text_parts.append(msg.get_content())
        elif ctype == "text/html":
            html_parts.append(msg.get_content())
    return "\n".join(text_parts), "\n".join(html_parts)


def _extract_attachments(msg: EmailMessage) -> list[Attachment]:
    import hashlib

    attachments = []
    if not msg.is_multipart():
        return attachments
    for part in msg.walk():
        if part.get_content_disposition() != "attachment":
            continue
        payload = part.get_payload(decode=True) or b""
        attachments.append(
            Attachment(
                filename=part.get_filename() or "(unnamed)",
                content_type=part.get_content_type(),
                size_bytes=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
            )
        )
    return attachments


def parse_eml(path: str) -> ParsedEmail:
    with open(path, "rb") as f:
        return parse_eml_bytes(f.read())


def parse_eml_bytes(data: bytes) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    return _build_parsed_email(msg)


def _build_parsed_email(msg: EmailMessage) -> ParsedEmail:
    from_display, from_addr = parseaddr(msg.get("From", ""))
    _, reply_to_addr = parseaddr(msg.get("Reply-To", ""))
    to_addrs = [addr for _, addr in getaddresses(msg.get_all("To", []))]

    body_text, body_html = _extract_body(msg)
    urls = sorted(set(URL_RE.findall(body_text) + URL_RE.findall(body_html)))

    return ParsedEmail(
        raw=msg,
        subject=msg.get("Subject", ""),
        from_addr=from_addr,
        from_display=from_display,
        reply_to_addr=reply_to_addr,
        to_addrs=to_addrs,
        received_headers=msg.get_all("Received", []) or [],
        auth_results_headers=msg.get_all("Authentication-Results", []) or [],
        body_text=body_text,
        body_html=body_html,
        urls=urls,
        attachments=_extract_attachments(msg),
    )
