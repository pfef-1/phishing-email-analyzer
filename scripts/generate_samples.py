"""Generate synthetic .eml fixtures used for testing/demo. No real malware or live data --
all bytes and addresses here are made up for this project."""
from __future__ import annotations

import os
from email.message import EmailMessage

SAMPLES_DIR = os.path.join(os.path.dirname(__file__), "..", "samples")


def build_phishing_sample() -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = "Urgent: Your account has been limited"
    msg["From"] = '"PayPal Support" <alerts@paypa1-secure.com>'
    msg["Reply-To"] = "recovery-team@mail-secure.ru"
    msg["To"] = "victim@example.com"
    msg["Authentication-Results"] = (
        "mx.example.com; spf=fail smtp.mailfrom=paypa1-secure.com; "
        "dkim=none; dmarc=fail"
    )
    # Deliberately no Received headers, to also trigger that check.

    msg.set_content(
        "We noticed unusual activity on your account.\n"
        "Please verify your information immediately to avoid suspension.\n"
        "https://www.paypal.com/verify\n"
    )
    msg.add_alternative(
        """\
        <html><body>
        <p>We noticed unusual activity on your account.</p>
        <p>Please verify your information immediately to avoid suspension:</p>
        <p><a href="http://203.0.113.5/verify-account">https://www.paypal.com/verify</a></p>
        <p>Or download and review your account statement:</p>
        <p><a href="http://bit.ly/3fakeLink">Account Statement</a></p>
        </body></html>
        """,
        subtype="html",
    )

    fake_exe_bytes = b"MZ-this-is-not-a-real-executable-just-test-bytes-for-a-cv-project"
    msg.add_attachment(
        fake_exe_bytes,
        maintype="application",
        subtype="octet-stream",
        filename="invoice.pdf.exe",
    )

    return msg


def build_benign_sample() -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = "[phishing-email-analyzer] New issue opened"
    msg["From"] = '"GitHub" <notifications@github.com>'
    msg["To"] = "pfefferlet@gmail.com"
    msg["Authentication-Results"] = (
        "mx.google.com; spf=pass smtp.mailfrom=github.com; "
        "dkim=pass header.d=github.com; dmarc=pass"
    )
    msg["Received"] = "from mail-relay1.github.com by mx.google.com; Sat, 22 Aug 2026 18:00:00 -0400"
    msg["Received"] = "from internal-mta.github.com by mail-relay1.github.com; Sat, 22 Aug 2026 17:59:50 -0400"

    msg.set_content(
        "A new issue was opened in phishing-email-analyzer.\n"
        "View it here: https://github.com/pfef-1/phishing-email-analyzer/issues/1\n"
    )
    msg.add_alternative(
        """\
        <html><body>
        <p>A new issue was opened in <b>phishing-email-analyzer</b>.</p>
        <p><a href="https://github.com/pfef-1/phishing-email-analyzer/issues/1">github.com/pfef-1/phishing-email-analyzer/issues/1</a></p>
        </body></html>
        """,
        subtype="html",
    )
    return msg


def main() -> None:
    os.makedirs(SAMPLES_DIR, exist_ok=True)

    with open(os.path.join(SAMPLES_DIR, "phishing_sample.eml"), "wb") as f:
        f.write(bytes(build_phishing_sample()))

    with open(os.path.join(SAMPLES_DIR, "benign_sample.eml"), "wb") as f:
        f.write(bytes(build_benign_sample()))

    print("Wrote samples/phishing_sample.eml and samples/benign_sample.eml")


if __name__ == "__main__":
    main()
