import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from phishing_analyzer.parser import parse_eml

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")


@pytest.fixture
def phishing_email():
    return parse_eml(os.path.join(SAMPLES_DIR, "phishing_sample.eml"))


@pytest.fixture
def benign_email():
    return parse_eml(os.path.join(SAMPLES_DIR, "benign_sample.eml"))
