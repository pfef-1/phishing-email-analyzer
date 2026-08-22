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
    args = parser.parse_args(argv)

    email = parse_eml(args.eml_file)
    verdict = analyze(email)

    if args.json:
        print(to_json(email, verdict))
    else:
        print_report(email, verdict)

    return 0


if __name__ == "__main__":
    sys.exit(main())
