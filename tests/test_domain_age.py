from datetime import datetime, timedelta, timezone

from phishing_analyzer.checks.domain_age import check_domain_age
from phishing_analyzer.scoring import analyze


def _fake_lookup(registered_days_ago: dict[str, int]):
    """Build a fake `lookup` function for check_domain_age that returns a
    registration date N days ago for known domains, None otherwise --
    avoids making real RDAP calls in tests."""
    now = datetime.now(timezone.utc)

    def lookup(domain: str):
        if domain not in registered_days_ago:
            return None
        return now - timedelta(days=registered_days_ago[domain])

    return lookup


def test_brand_new_domain_flagged_high(phishing_email):
    lookup = _fake_lookup({"paypa1-secure.com": 2})
    findings = check_domain_age(phishing_email, lookup=lookup)
    assert any(f.severity.name == "HIGH" and "paypa1-secure.com" in f.message for f in findings)


def test_moderately_new_domain_flagged_medium(phishing_email):
    lookup = _fake_lookup({"paypa1-secure.com": 15})
    findings = check_domain_age(phishing_email, lookup=lookup)
    assert any(f.severity.name == "MEDIUM" and "paypa1-secure.com" in f.message for f in findings)


def test_old_domain_not_flagged(phishing_email):
    lookup = _fake_lookup({"paypa1-secure.com": 3650})
    findings = check_domain_age(phishing_email, lookup=lookup)
    assert findings == []


def test_failed_lookup_produces_no_finding(phishing_email):
    findings = check_domain_age(phishing_email, lookup=lambda domain: None)
    assert findings == []


def test_brand_domain_is_never_checked(phishing_email):
    """paypal.com appears as a body link in the phishing fixture -- make sure
    a known-brand domain is skipped rather than spending a lookup on it."""
    calls = []

    def lookup(domain: str):
        calls.append(domain)
        return None

    check_domain_age(phishing_email, lookup=lookup)
    assert "paypal.com" not in calls


def test_analyze_excludes_domain_age_by_default(phishing_email):
    """analyze() must not make network calls unless explicitly asked to."""
    verdict = analyze(phishing_email)
    assert all(f.check != "domain_age" for f in verdict.findings)


def test_analyze_includes_domain_age_when_requested(monkeypatch, phishing_email):
    import phishing_analyzer.checks.domain_age as domain_age_module

    monkeypatch.setattr(
        domain_age_module,
        "_fetch_registration_date",
        _fake_lookup({"paypa1-secure.com": 1}),
    )

    verdict = analyze(phishing_email, include_domain_age=True)
    assert any(f.check == "domain_age" for f in verdict.findings)
