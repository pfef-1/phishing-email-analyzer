"""URL-based phishing indicators: shorteners, IP-literal links, anchor-text mismatches, lookalike domains."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

import tldextract
from bs4 import BeautifulSoup

from ..findings import Finding, Severity
from ..parser import ParsedEmail
from .utils import levenshtein

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

# Registrable domains of major brands commonly impersonated in phishing.
BRAND_DOMAINS = {
    "paypal.com", "apple.com", "amazon.com", "google.com",
    "docusign.com", "wellsfargo.com", "chase.com", "bankofamerica.com",
    "irs.gov", "dropbox.com", "netflix.com",
    # Microsoft's ecosystem spans many domains, and Microsoft/Office 365
    # credential-phishing is one of the most common lures seen in the wild.
    "microsoft.com", "microsoftonline.com", "office.com", "office365.com",
    "microsoft365.com", "outlook.com", "live.com",
}

# Max edit distance (as a fraction of the brand name's length) still worth
# flagging as a likely typosquat, e.g. "micros0ft" vs "microsoft" -> distance 1,
# or "micorsoft" (transposed letters) vs "microsoft" -> distance 2.
LOOKALIKE_DISTANCE_RATIO = 0.25


def _registrable_domain(url: str) -> str:
    ext = tldextract.extract(url)
    return ".".join(p for p in (ext.domain, ext.suffix) if p)


def _looks_like_ip(host: str) -> bool:
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def check_shorteners(email: ParsedEmail) -> list[Finding]:
    findings = []
    for url in email.urls:
        domain = _registrable_domain(url)
        if domain in SHORTENER_DOMAINS:
            findings.append(
                Finding(
                    check="url_shortener",
                    severity=Severity.MEDIUM,
                    message=f"Link uses a URL shortener ({domain}), true destination is hidden",
                    detail=url,
                )
            )
    return findings


def check_ip_literal_urls(email: ParsedEmail) -> list[Finding]:
    findings = []
    for url in email.urls:
        host = urlparse(url).hostname or ""
        if _looks_like_ip(host):
            findings.append(
                Finding(
                    check="ip_literal_url",
                    severity=Severity.HIGH,
                    message="Link points directly to an IP address instead of a domain name",
                    detail=url,
                )
            )
    return findings


def check_lookalike_domains(email: ParsedEmail) -> list[Finding]:
    """Flag domains that closely resemble a well-known brand without being it exactly.

    Three different tricks are covered here, since no single check catches all of them:
      1. Brand name embedded verbatim in a longer domain, e.g. "secure-paypal-login.com"
         (substring match).
      2. Brand name with a character swapped for a lookalike, e.g. "micros0ft.com"
         or "paypa1.com" (edit-distance match -- a substring check misses these
         entirely, since "paypal" is not a substring of "paypa1").
      3. Both at once, e.g. "paypa1-secure.com" -- a typo'd brand name glued to an
         extra word. Comparing the *whole* domain to the brand name misses this
         because the lengths are too different, so instead each hyphen/underscore
         -separated segment of the domain is checked on its own.

    Checked against both the domains in body URLs *and* the From/Reply-To sending
    domains -- a spoofed sender address (e.g. From: alerts@paypa1-secure.com) may
    never appear as a clickable link at all.
    """
    candidates: list[tuple[str, str]] = [(url, _registrable_domain(url)) for url in email.urls]
    if email.from_addr:
        candidates.append((f"From: {email.from_addr}", _registrable_domain(email.from_addr)))
    if email.reply_to_addr:
        candidates.append((f"Reply-To: {email.reply_to_addr}", _registrable_domain(email.reply_to_addr)))

    findings = []
    seen_domains: set[str] = set()
    for source, domain in candidates:
        if not domain or domain in BRAND_DOMAINS or domain in seen_domains:
            continue
        seen_domains.add(domain)
        base = domain.split(".")[0]
        segments = [s for s in re.split(r"[-_]", base) if s] or [base]

        for brand in BRAND_DOMAINS:
            brand_name = brand.split(".")[0]
            max_distance = max(1, round(len(brand_name) * LOOKALIKE_DISTANCE_RATIO))

            if brand_name in base:
                findings.append(
                    Finding(
                        check="lookalike_domain",
                        severity=Severity.HIGH,
                        message=f'Domain "{domain}" embeds brand name "{brand_name}" but does not match "{brand}"',
                        detail=source,
                    )
                )
                break

            close_segment = next(
                (
                    seg for seg in segments
                    if abs(len(seg) - len(brand_name)) <= max_distance
                    and levenshtein(seg, brand_name) <= max_distance
                ),
                None,
            )
            if close_segment:
                findings.append(
                    Finding(
                        check="lookalike_domain",
                        severity=Severity.HIGH,
                        message=f'Domain "{domain}" is a likely typosquat of "{brand}" '
                        f'(segment "{close_segment}" is edit-distance {levenshtein(close_segment, brand_name)} from "{brand_name}")',
                        detail=source,
                    )
                )
                break
    return findings


def check_anchor_text_mismatch(email: ParsedEmail) -> list[Finding]:
    """In HTML mail, flag <a> tags whose visible text is a URL/domain that differs
    from where the link actually goes -- the classic 'hover to reveal' phishing trick."""
    findings = []
    if not email.body_html:
        return findings

    soup = BeautifulSoup(email.body_html, "html.parser")
    url_text_re = re.compile(r"(?:https?://)?([\w.-]+\.\w{2,})", re.IGNORECASE)

    for a in soup.find_all("a", href=True):
        href = a["href"]
        text = a.get_text(strip=True)
        match = url_text_re.search(text)
        if not match:
            continue
        text_domain = _registrable_domain(match.group(1))
        href_domain = _registrable_domain(href)
        if text_domain and href_domain and text_domain != href_domain:
            findings.append(
                Finding(
                    check="anchor_text_mismatch",
                    severity=Severity.HIGH,
                    message=f'Link text shows "{text}" but actually points to "{href_domain}"',
                    detail=f"href={href}",
                )
            )
    return findings


CHECKS = [
    check_shorteners,
    check_ip_literal_urls,
    check_lookalike_domains,
    check_anchor_text_mismatch,
]
