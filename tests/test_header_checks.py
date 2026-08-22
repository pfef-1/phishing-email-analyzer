from phishing_analyzer.checks.headers import (
    check_auth_results,
    check_display_name_spoofing,
    check_received_chain,
    check_reply_to_mismatch,
)


def test_auth_results_flags_spf_and_dmarc_failure(phishing_email):
    findings = check_auth_results(phishing_email)
    messages = [f.message for f in findings]
    assert any("SPF" in m and "failed" in m for m in messages)
    assert any("DMARC" in m and "failed" in m for m in messages)


def test_auth_results_clean_on_benign_email(benign_email):
    findings = check_auth_results(benign_email)
    assert findings == []


def test_reply_to_mismatch_detected(phishing_email):
    findings = check_reply_to_mismatch(phishing_email)
    assert len(findings) == 1
    assert "mail-secure.ru" in findings[0].message


def test_reply_to_mismatch_absent_when_no_reply_to(benign_email):
    assert check_reply_to_mismatch(benign_email) == []


def test_display_name_spoofing_detected(phishing_email):
    findings = check_display_name_spoofing(phishing_email)
    assert any("paypal" in f.message.lower() for f in findings)


def test_received_chain_flags_missing_headers(phishing_email):
    findings = check_received_chain(phishing_email)
    assert any("No Received headers" in f.message for f in findings)


def test_received_chain_clean_with_multiple_hops(benign_email):
    assert check_received_chain(benign_email) == []
