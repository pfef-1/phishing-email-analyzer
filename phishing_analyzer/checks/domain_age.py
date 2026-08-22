"""Flag emails whose sending/linked domains were registered very recently.

Newly-registered domains are one of the strongest real-world phishing signals:
legitimate businesses have usually owned their domain for years, while phishing
infrastructure is often registered days (sometimes hours) before it's used.

This looks the registration date up via RDAP (the modern, JSON-over-HTTPS
replacement for the old WHOIS protocol) instead of shelling out to a `whois`
binary, so it works with just the `requests` library already used elsewhere
in this project.

Rather than relying on a single third-party RDAP mirror (rdap.org turned out
to sit behind Cloudflare bot-protection that blocked plain script requests
with a 403), this queries IANA's official RDAP bootstrap registry to find the
correct authoritative RDAP server for each domain's TLD, then queries that
server directly -- the standards-compliant way RDAP is meant to be used.
"""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
from typing import Callable, Optional

import requests

from ..findings import Finding, Severity
from ..parser import ParsedEmail
from .urls import BRAND_DOMAINS, _registrable_domain

IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
REQUEST_TIMEOUT_SECONDS = 4.0
MAX_DOMAINS_TO_CHECK = 5

HIGH_RISK_AGE_DAYS = 7
MEDIUM_RISK_AGE_DAYS = 30


@lru_cache(maxsize=1)
def _rdap_base_urls_by_tld() -> dict[str, str]:
    """Fetch and cache IANA's TLD -> RDAP server mapping. Returns {} on
    failure so callers degrade gracefully instead of crashing."""
    try:
        resp = requests.get(IANA_BOOTSTRAP_URL, timeout=REQUEST_TIMEOUT_SECONDS)
        resp.raise_for_status()
        data = resp.json()
    except (requests.RequestException, ValueError):
        return {}

    mapping: dict[str, str] = {}
    for tlds, base_urls in data.get("services", []):
        if not base_urls:
            continue
        for tld in tlds:
            mapping[tld] = base_urls[0]
    return mapping


@lru_cache(maxsize=256)
def _fetch_registration_date(domain: str) -> Optional[datetime]:
    """Look up a domain's registration date via RDAP. Returns None on any
    failure (network error, unsupported TLD, missing data) -- domain age is a
    nice-to-have signal, not something that should ever break the scan."""
    tld = domain.rsplit(".", 1)[-1].lower()
    base_url = _rdap_base_urls_by_tld().get(tld)
    if not base_url:
        return None

    try:
        resp = requests.get(f"{base_url.rstrip('/')}/domain/{domain}", timeout=REQUEST_TIMEOUT_SECONDS)
        if resp.status_code != 200:
            return None
        data = resp.json()
    except (requests.RequestException, ValueError):
        return None

    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            raw_date = event.get("eventDate", "")
            try:
                return datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
            except ValueError:
                return None
    return None


def _candidate_domains(email: ParsedEmail) -> list[str]:
    """The sender's domain matters most, so it's checked first; body-link
    domains are checked next, up to a small cap to limit outbound lookups."""
    domains: list[str] = []
    seen: set[str] = set()

    from_domain = _registrable_domain(email.from_addr)
    if from_domain:
        domains.append(from_domain)
        seen.add(from_domain)

    for url in email.urls:
        if len(domains) >= MAX_DOMAINS_TO_CHECK:
            break
        domain = _registrable_domain(url)
        if domain and domain not in seen and domain not in BRAND_DOMAINS:
            domains.append(domain)
            seen.add(domain)

    return domains


def check_domain_age(
    email: ParsedEmail,
    *,
    lookup: Optional[Callable[[str], Optional[datetime]]] = None,
) -> list[Finding]:
    # Resolved at call time (rather than bound as a default argument) so that
    # tests can monkeypatch _fetch_registration_date at the module level.
    lookup = lookup or _fetch_registration_date

    findings: list[Finding] = []
    now = datetime.now(timezone.utc)

    for domain in _candidate_domains(email):
        if domain in BRAND_DOMAINS:
            continue

        registered = lookup(domain)
        if registered is None:
            continue

        age_days = (now - registered).days
        if age_days < 0:
            continue

        if age_days < HIGH_RISK_AGE_DAYS:
            findings.append(
                Finding(
                    check="domain_age",
                    severity=Severity.HIGH,
                    message=f'Domain "{domain}" was registered only {age_days} day(s) ago',
                    detail=f"Registered: {registered.date().isoformat()}",
                )
            )
        elif age_days < MEDIUM_RISK_AGE_DAYS:
            findings.append(
                Finding(
                    check="domain_age",
                    severity=Severity.MEDIUM,
                    message=f'Domain "{domain}" was registered {age_days} days ago',
                    detail=f"Registered: {registered.date().isoformat()}",
                )
            )

    return findings


CHECKS = [check_domain_age]
