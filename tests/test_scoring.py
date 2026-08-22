from phishing_analyzer.scoring import analyze


def test_phishing_email_scores_high(phishing_email):
    verdict = analyze(phishing_email)
    assert verdict.label == "LIKELY PHISHING"
    assert verdict.score >= 60


def test_benign_email_scores_zero(benign_email):
    verdict = analyze(benign_email)
    assert verdict.label == "LIKELY BENIGN"
    assert verdict.score == 0
    assert verdict.findings == []
