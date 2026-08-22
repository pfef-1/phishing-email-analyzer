from __future__ import annotations

import argparse
import sys

from .parser import parse_eml
from .report import print_report, to_json
from .scoring import analyze


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phishing-analyzer",
        description="Analyze a raw .eml file for phishing indicators.",
    )
    parser.add_argument("eml_file", help="Path to the .eml file to analyze")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON instead of a report")
    parser.add_argument(
        "--check-domain-age",
        action="store_true",
        help="Also look up domain registration dates via RDAP (requires internet, adds a few seconds)",
    )
    args = parser.parse_args(argv)

    email = parse_eml(args.eml_file)
    verdict = analyze(email, include_domain_age=args.check_domain_age)

    if args.json:
        print(to_json(email, verdict))
    else:
        print_report(email, verdict)

    return 0


if __name__ == "__main__":
    sys.exit(main())
