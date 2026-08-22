"""Run all checks against a parsed email and aggregate them into a risk score + verdict."""
from __future__ import annotations

from dataclasses import dataclass

from .checks import attachments, headers, urls
from .findings import SEVERITY_WEIGHT, Finding
from .parser import ParsedEmail

ALL_CHECKS = [*headers.CHECKS, *urls.CHECKS, *attachments.CHECKS]

MAX_SCORE = 100


@dataclass
class Verdict:
    findings: list[Finding]
    score: int
    label: str


def _label_for(score: int) -> str:
    if score >= 60:
        return "LIKELY PHISHING"
    if score >= 25:
        return "SUSPICIOUS"
    return "LIKELY BENIGN"


def analyze(email: ParsedEmail) -> Verdict:
    findings: list[Finding] = []
    for check in ALL_CHECKS:
        findings.extend(check(email))

    raw_score = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    score = min(raw_score, MAX_SCORE)

    findings.sort(key=lambda f: f.severity.value, reverse=True)
    return Verdict(findings=findings, score=score, label=_label_for(score))
