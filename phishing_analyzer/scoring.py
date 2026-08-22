"""Run all checks against a parsed email and aggregate them into a risk score + verdict."""
from __future__ import annotations

from dataclasses import dataclass

from .checks import attachments, domain_age, headers, urls
from .findings import SEVERITY_WEIGHT, Finding
from .parser import ParsedEmail

# Offline checks only -- fast, deterministic, safe to run in tests and CI.
ALL_CHECKS = [*headers.CHECKS, *urls.CHECKS, *attachments.CHECKS]

# Domain-age lookups hit a live RDAP service, so they're opt-in (see
# analyze(..., include_domain_age=True)) rather than run by default.
DOMAIN_AGE_CHECKS = domain_age.CHECKS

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


def analyze(email: ParsedEmail, *, include_domain_age: bool = False) -> Verdict:
    checks = ALL_CHECKS + DOMAIN_AGE_CHECKS if include_domain_age else ALL_CHECKS

    findings: list[Finding] = []
    for check in checks:
        findings.extend(check(email))

    raw_score = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    score = min(raw_score, MAX_SCORE)

    findings.sort(key=lambda f: f.severity.value, reverse=True)
    return Verdict(findings=findings, score=score, label=_label_for(score))
