# Phishing Email Analyzer

A Python tool that reads a raw `.eml` email and does the first round of checks a SOC analyst would do when someone reports a suspicious email. It gives the email a risk score and lists every reason behind it. Runs as a CLI or a small Flask web app.

## What It Found

Run against the fake phishing email in `samples/`, it scored **100/100, LIKELY PHISHING**, with **12 findings** (1 critical, 7 high, 4 medium). The main catches:

| What it caught | Why it matters |
|---|---|
| Attachment `invoice.pdf.exe` | A program dressed up as a PDF (double extension) |
| Sender domain `paypa1-secure.com` | One character off from `paypal.com`. Caught with an edit-distance check, not a simple keyword search |
| Link text shows a PayPal URL but goes to `203.0.113.5` | The real destination is a raw IP address, hidden behind fake link text |
| SPF and DMARC both failed | The sending server isn't allowed to send for that domain |
| Replies go to `mail-secure.ru` | Reply-To doesn't match the sender, so answers go to the attacker |
| `bit.ly` link, display name "PayPal Support", no `Received` headers | Hidden destination, brand impersonation, and a header trail that looks forged or stripped |

Run against a real GitHub notification email, it scored **0/100, LIKELY BENIGN** with no findings, so it isn't just flagging everything.

Testing also caught a gap in my own code: the lookalike check first only looked at links, so it completely missed the spoofed domain in the `From` header. That's fixed now (details [below](#detecting-lookalike-domains)). All **29 tests pass**.

![Web interface showing a phishing result](docs/screenshots/webapp-phishing-result.png)

## Why I Built This

When analyzing a suspicious email, there are a lot of different things to check. You might look at the sender, SPF/DKIM/DMARC results, links, attachments, Reply-To addresses, and the domains being used.

I wanted to put those checks into one tool that could analyze an email in a few seconds and, more importantly, explain why it was considered suspicious.

The tool gives each finding a severity from `INFO` to `CRITICAL` and combines them into a score from 0–100.

The final verdict is one of:

* `LIKELY BENIGN`
* `SUSPICIOUS`
* `LIKELY PHISHING`

## Example Output

A shortened version of the CLI output for the phishing sample:

```text
Subject: Urgent: Your account has been limited
From: PayPal Support <alerts@paypa1-secure.com>
Reply-To: recovery-team@mail-secure.ru

Risk score: 100/100  LIKELY PHISHING

CRITICAL  dangerous_attachment  "invoice.pdf.exe" is a high-risk executable/script type (.exe)
HIGH      auth_results          SPF check failed (fail)
HIGH      auth_results          DMARC check failed (fail)
HIGH      reply_to_mismatch     Reply-To domain (mail-secure.ru) differs from From domain (paypa1-secure.com)
HIGH      ip_literal_url        Link points directly to an IP address instead of a domain name
HIGH      lookalike_domain      "paypa1-secure.com" is a likely typosquat of "paypal.com"
HIGH      anchor_text_mismatch  Link text shows a PayPal URL but actually points to "203.0.113.5"
HIGH      double_extension      "invoice.pdf.exe" uses a double extension to disguise its real type
MEDIUM    auth_results          DKIM not evaluated (none)
MEDIUM    display_name_spoofing Display name references "paypal" but sending domain is "paypa1-secure.com"
MEDIUM    received_chain        No Received headers present
MEDIUM    url_shortener         Link uses a URL shortener (bit.ly), true destination is hidden
```

The important part is that it doesn't just say "this is phishing." It shows the specific reasons that contributed to the score.

## What It Checks

### Email Headers

The analyzer checks:

* SPF, DKIM and DMARC results
* `Reply-To` domains that don't match the sender
* Suspicious display names
* Short or missing `Received` headers

For example:

```text
PayPal Support <alerts@totally-not-paypal.com>
```

The display name says PayPal, but the actual email address doesn't match.

### Links

The tool checks for:

* URL shorteners such as `bit.ly`
* Links using an IP address instead of a domain
* Links where the displayed URL doesn't match the actual destination
* Lookalike or typosquatted domains

The last one was one of the more interesting parts of the project.

### Attachments

It also checks for potentially dangerous attachments, including:

* `.exe`
* `.js`
* `.hta`
* `.docm`
* `.zip`
* Other potentially dangerous file types
* Double extensions such as `invoice.pdf.exe`

A file called `invoice.pdf.exe` is a good example because the first extension can make the file look harmless at first glance.

## Detecting Lookalike Domains

One of the things I wanted the analyzer to catch was domains that are designed to look like legitimate brands.

A basic check could just search for the word `"paypal"` in a domain. That would catch something like:

```text
secure-paypal-login.com
```

But it wouldn't catch:

```text
paypa1-secure.com
```

because `paypal` isn't actually present.

To handle this, I implemented Levenshtein distance myself using dynamic programming.

The analyzer breaks the domain into sections and compares them against known brand names. If the difference is small enough, it can flag the domain as a possible typosquat.

For example:

```text
paypal
paypa1
```

Only one character is different, which makes it suspicious.

I also found an issue while testing this. My first version only checked URLs inside the email body. The phishing sample used `paypa1-secure.com` in the `From` and `Reply-To` headers instead of as a clickable link, so the check completely missed it.

I fixed this by making the domain check look at the sender headers as well as URLs in the email body.

That was a good example of why testing matters. The original code technically worked, but it wasn't checking one of the most important places where a spoofed domain could appear.

## Domain Age Checking

Another feature I added was domain age checking.

This one is optional because, unlike the other checks, it requires an internet connection and a live lookup.

The idea is to check how recently a sender or linked domain was registered. A domain that was created very recently can be another useful phishing indicator.

I used RDAP instead of the older WHOIS approach.

Initially, I was using a public RDAP service directly. It worked during some manual testing but later started returning nothing because the service was blocking the requests.

I changed the implementation to use IANA's RDAP bootstrap information to find the correct authoritative RDAP server for each domain and then query that server directly.

This made the lookup more reliable and also taught me that you can't always assume a third-party API or service will behave the same way in every situation.

## Web Interface

I also built a small Flask web interface around the same analysis engine.

The user can paste the raw email source into the webpage and get the same findings, score and verdict as the CLI version.

It can be started with:

```bash
python webapp/app.py
```

Then the interface is available locally at:

```text
http://localhost:5050
```

I also added example buttons so the user can immediately test the analyzer with a fake phishing email or a benign email without having to find their own `.eml` file.

| Empty | Benign result |
|---|---|
| ![Empty web interface](docs/screenshots/webapp-empty.png) | ![Benign result](docs/screenshots/webapp-benign-result.png) |

The CLI and web interface both use the same underlying analysis code, so the results stay consistent between them.

## Usage

Create the virtual environment and install the requirements:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run the analyzer:

```bash
python -m phishing_analyzer path/to/email.eml
```

For JSON output:

```bash
python -m phishing_analyzer path/to/email.eml --json
```

The project also includes two fake sample emails in `samples/`: one phishing example and one benign example.

## Testing

I used `pytest` to test the different parts of the analyzer.

```bash
pip install pytest
python -m pytest -v
```

There are 29 tests covering the individual checks, scoring system, and the sample emails.

The domain-age tests use a fake lookup function instead of making real internet requests. This keeps the tests fast and means the test suite doesn't depend on an internet connection.

## Project Structure

```text
phishing_analyzer/
  parser.py          # Parses raw .eml files
  findings.py        # Finding and severity types
  checks/
    headers.py       # SPF/DKIM/DMARC and sender checks
    urls.py           # URL and lookalike domain checks
    attachments.py   # Attachment checks
    domain_age.py    # RDAP domain age lookup
    utils.py         # Levenshtein distance
  scoring.py         # Calculates the risk score
  report.py          # Terminal and JSON reports
  cli.py             # Command-line interface
```

## Possible Improvements

There are a few things I would add if I continued developing it:

* Test it against a real phishing email dataset instead of mainly synthetic samples
* Add VirusTotal lookups for URLs and attachment hashes
* Add detection for Unicode homoglyphs, such as using Cyrillic characters that look like Latin characters
* Improve the scoring system using results from a larger dataset

## What I Took From This Project

The biggest thing I took from this project was learning how to turn a bunch of individual security checks into one tool that actually gives useful results.

I also liked the troubleshooting side of it. The lookalike domain check originally worked for URLs but missed the sender's domain, and the first RDAP implementation didn't work reliably against real domains. Both issues were found through testing and then fixed.

It also gave me more experience working with email headers, authentication results, DNS/domain information, Python, Flask, APIs, automated testing, and security-focused parsing.

Overall, the project was basically taking the manual process of looking at a suspicious email and turning it into something that can do the first round of analysis automatically.
