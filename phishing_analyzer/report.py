"""Render analysis results as a terminal report or JSON."""
from __future__ import annotations

import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .findings import Severity
from .parser import ParsedEmail
from .scoring import Verdict

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_LABEL_STYLE = {
    "LIKELY PHISHING": "bold white on red",
    "SUSPICIOUS": "bold black on yellow",
    "LIKELY BENIGN": "bold white on green",
}


def print_report(email: ParsedEmail, verdict: Verdict) -> None:
    console = Console()

    console.print(
        Panel(
            f"[bold]Subject:[/bold] {email.subject}\n"
            f"[bold]From:[/bold] {email.from_display} <{email.from_addr}>\n"
            f"[bold]Reply-To:[/bold] {email.reply_to_addr or '(none)'}\n"
            f"[bold]To:[/bold] {', '.join(email.to_addrs) or '(none)'}\n"
            f"[bold]URLs found:[/bold] {len(email.urls)}   "
            f"[bold]Attachments:[/bold] {len(email.attachments)}",
            title="Email Summary",
        )
    )

    score_text = f"Risk score: {verdict.score}/100  —  {verdict.label}"
    console.print(Panel(score_text, style=_LABEL_STYLE.get(verdict.label, "")))

    if not verdict.findings:
        console.print("[green]No indicators triggered.[/green]")
        return

    table = Table(title="Findings", show_lines=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Check", no_wrap=True)
    table.add_column("Message")
    table.add_column("Detail", overflow="fold")

    for f in verdict.findings:
        style = _SEVERITY_STYLE.get(f.severity, "")
        table.add_row(
            f"[{style}]{f.severity.name}[/{style}]",
            f.check,
            f.message,
            f.detail,
        )

    console.print(table)


def to_json(email: ParsedEmail, verdict: Verdict) -> str:
    payload = {
        "subject": email.subject,
        "from": email.from_addr,
        "from_display": email.from_display,
        "reply_to": email.reply_to_addr,
        "to": email.to_addrs,
        "url_count": len(email.urls),
        "urls": email.urls,
        "attachments": [
            {
                "filename": a.filename,
                "content_type": a.content_type,
                "size_bytes": a.size_bytes,
                "sha256": a.sha256,
            }
            for a in email.attachments
        ],
        "score": verdict.score,
        "label": verdict.label,
        "findings": [
            {
                "check": f.check,
                "severity": f.severity.name,
                "message": f.message,
                "detail": f.detail,
            }
            for f in verdict.findings
        ],
    }
    return json.dumps(payload, indent=2)
