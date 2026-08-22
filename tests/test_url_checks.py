from phishing_analyzer.checks.urls import (
    check_anchor_text_mismatch,
    check_ip_literal_urls,
    check_lookalike_domains,
    check_shorteners,
)


def test_ip_literal_detected(phishing_email):
    findings = check_ip_literal_urls(phishing_email)
    assert len(findings) == 1
    assert "203.0.113.5" in findings[0].detail


def test_shortener_detected(phishing_email):
    findings = check_shorteners(phishing_email)
    assert any("bit.ly" in f.message for f in findings)


def test_anchor_text_mismatch_detected(phishing_email):
    findings = check_anchor_text_mismatch(phishing_email)
    assert len(findings) == 1
    assert "paypal.com" in findings[0].message


def test_lookalike_domain_catches_typosquatted_sender(phishing_email):
    """paypa1-secure.com never appears as a clickable link -- only in the From
    header -- so this also verifies the check looks at sender headers, not just
    body URLs."""
    findings = check_lookalike_domains(phishing_email)
    assert any("paypa1-secure.com" in f.detail or "paypa1-secure.com" in f.message for f in findings)


def test_no_false_positives_on_benign_email(benign_email):
    assert check_ip_literal_urls(benign_email) == []
    assert check_shorteners(benign_email) == []
    assert check_anchor_text_mismatch(benign_email) == []
    assert check_lookalike_domains(benign_email) == []
