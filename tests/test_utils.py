from phishing_analyzer.checks.utils import levenshtein


def test_identical_strings():
    assert levenshtein("microsoft", "microsoft") == 0


def test_single_substitution():
    assert levenshtein("paypa1", "paypal") == 1


def test_transposition_counts_as_two_edits():
    assert levenshtein("micorsoft", "microsoft") == 2


def test_insertion():
    assert levenshtein("rnicrosoft", "microsoft") == 2


def test_empty_string():
    assert levenshtein("", "abc") == 3
    assert levenshtein("abc", "") == 3
