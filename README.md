# Phishing Email Analyzer

A command-line tool that inspects a raw `.eml` file and scores it for phishing indicators —
the same kind of triage a SOC analyst does manually when a user reports a suspicious email.

```
$ python -m phishing_analyzer samples/phishing_sample.eml

╭─────────────────────────────── Email Summary ────────────────────────────────╮
│ Subject: Urgent: Your account has been limited                               │
│ From: PayPal Support <alerts@paypa1-secure.com>                              │
│ Reply-To: recovery-team@mail-secure.ru                                       │
╰──────────────────────────────────────────────────────────────────────────────╯
╭──────────────────────────────────────────────────────────────────────────────╮
│ Risk score: 100/100  —  LIKELY PHISHING                                      │
╰──────────────────────────────────────────────────────────────────────────────╯
                                    Findings
 CRITICAL  dangerous_attachment  "invoice.pdf.exe" is a high-risk executable...
 HIGH      auth_results          SPF check failed (fail)
 HIGH      reply_to_mismatch     Reply-To domain (mail-secure.ru) differs from From...
 HIGH      lookalike_domain      "paypa1-secure.com" is a likely typosquat of "paypal.com"...
 ...
```

## Why I built this

Most "look at this email" phishing checklists are manual. I wanted to encode the actual
rules an analyst applies — header authentication, sender/domain spoofing, link
misdirection, dangerous attachments — into something that runs in a few seconds and
explains *why* it flagged what it flagged.

## What it checks

**Headers**
- `SPF` / `DKIM` / `DMARC` results from the `Authentication-Results` header
- `Reply-To` silently pointing to a different domain than `From`
- Display-name spoofing (`"PayPal Support" <alerts@totally-not-paypal.com>`)
- Missing/short `Received` chain (possible direct injection)

**Links**
- URL shorteners hiding the real destination (`bit.ly`, `tinyurl.com`, ...)
- Links that point straight at an IP address instead of a domain
- Anchor text that shows one URL but links somewhere else (the "hover to check" trick)
- **Lookalike / typosquatted domains** — see below, this is the interesting one

**Attachments**
- High-risk executable/script extensions (`.exe`, `.js`, `.hta`, ...)
- Macro-capable or archive types (`.docm`, `.zip`, ...)
- Double extensions used to disguise the real file type (`invoice.pdf.exe`)

Each finding carries a severity (`INFO` → `CRITICAL`), and the tool sums them into a
0–100 risk score with a verdict: `LIKELY BENIGN`, `SUSPICIOUS`, or `LIKELY PHISHING`.

## The interesting part: catching typosquatted domains

A naive check for brand impersonation just does `"paypal" in domain`. That catches
`secure-paypal-login.com`, but completely misses `paypa1-secure.com` — a single
character swap (`1` for `l`) that's one of the most common phishing tricks there is,
because `"paypal"` is literally not a substring of `"paypa1-secure"`.

To catch that, [`checks/utils.py`](phishing_analyzer/checks/utils.py) implements
**Levenshtein (edit) distance** from scratch — classic dynamic programming, no
libraries — and [`checks/urls.py`](phishing_analyzer/checks/urls.py) compares each
hyphen-separated segment of a domain against a list of known brand names, flagging
anything within a small edit-distance threshold.

That still wasn't enough on its own: the domain `paypa1-secure.com` in the test sample
only ever appears in the `From` and `Reply-To` headers, never as a clickable link in
the body. My first version only scanned body URLs, so it missed the sender's own
spoofed domain — arguably the most important place to catch it. The check now also
scans the sending headers, not just links in the body — see the commit history for how
that was found and fixed by writing a failing test first.

## Web UI

A small Flask front-end (`webapp/`) wraps the same analysis engine behind a paste-in
textarea instead of the CLI:

```bash
python webapp/app.py
```

Then open `http://localhost:5050`, paste an email's raw source, and it returns the
same score/verdict/findings the CLI produces, rendered as a report.
Background photo by [Cristian Palmer](https://unsplash.com/@cristianpalmer) on Unsplash.

## Usage

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m phishing_analyzer path/to/email.eml          # human-readable report
python -m phishing_analyzer path/to/email.eml --json   # machine-readable output
```

Two synthetic sample emails are included in `samples/` (a phishing attempt and a
benign one — both fabricated for this project, see `scripts/generate_samples.py`).

## Running the tests

```bash
pip install pytest
python -m pytest -v
```

22 tests cover each check module individually, plus the aggregate scoring logic, using
the two sample emails as fixtures.

## Project structure

```
phishing_analyzer/
  parser.py          # reads raw .eml bytes into a structured ParsedEmail
  findings.py         # Finding/Severity types shared by all checks
  checks/
    headers.py         # SPF/DKIM/DMARC, Reply-To mismatch, display-name spoofing, Received chain
    urls.py             # shorteners, IP-literal links, anchor-text mismatch, lookalike domains
    attachments.py      # dangerous/double extensions
    utils.py             # Levenshtein distance implementation
  scoring.py           # runs every check, aggregates into a 0-100 score + verdict
  report.py             # renders the terminal report / JSON output
  cli.py                 # argparse entry point
```

## Possible extensions

- VirusTotal lookups for URLs and attachment hashes (needs an API key)
- A small web UI to drag-and-drop an `.eml` file instead of using the CLI
- Homoglyph (Unicode lookalike character) detection, e.g. Cyrillic `а` vs Latin `a`
