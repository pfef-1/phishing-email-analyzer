"""Small Flask front-end for the phishing analyzer: paste raw email source, get a scored report back."""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from flask import Flask, jsonify, render_template, request

from phishing_analyzer.parser import parse_eml_bytes
from phishing_analyzer.scoring import analyze

app = Flask(__name__)

MAX_INPUT_BYTES = 2_000_000  # 2MB is generous for a pasted email


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    payload = request.get_json(silent=True) or {}
    raw = (payload.get("raw") or "").strip()

    if not raw:
        return jsonify({"error": "Paste an email's raw source first."}), 400
    if len(raw.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
        return jsonify({"error": "That's too large to analyze here (2MB limit)."}), 400

    try:
        email = parse_eml_bytes(raw.encode("utf-8", errors="replace"))
    except Exception:
        return jsonify({"error": "Couldn't parse that as an email. Paste the full raw source (headers included)."}), 400

    verdict = analyze(email, include_domain_age=bool(payload.get("check_domain_age")))

    return jsonify(
        {
            "subject": email.subject,
            "from": email.from_addr,
            "from_display": email.from_display,
            "reply_to": email.reply_to_addr,
            "url_count": len(email.urls),
            "attachment_count": len(email.attachments),
            "score": verdict.score,
            "label": verdict.label,
            "findings": [
                {
                    "check": f.check,
                    "severity": f.severity.name,
                    "message": f.message,
                    "detail": f.detail,
                }
                for f in verdict.findings
            ],
        }
    )


if __name__ == "__main__":
    app.run(debug=True, port=5050)
