from phishing_analyzer.checks.attachments import check_dangerous_extensions, check_double_extensions


def test_dangerous_extension_detected(phishing_email):
    findings = check_dangerous_extensions(phishing_email)
    assert len(findings) == 1
    assert findings[0].severity.name == "CRITICAL"
    assert "invoice.pdf.exe" in findings[0].message


def test_double_extension_detected(phishing_email):
    findings = check_double_extensions(phishing_email)
    assert len(findings) == 1
    assert "invoice.pdf.exe" in findings[0].message


def test_no_attachments_on_benign_email(benign_email):
    assert check_dangerous_extensions(benign_email) == []
    assert check_double_extensions(benign_email) == []
