"""Command-line interface for ScamShield ID.

Exit codes:
    0  risk level is low or medium
    2  risk level is high or critical
    1  usage / input error (empty input, file not found, input too large)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .analyzer import MAX_INPUT_BYTES, analyze


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scamshield",
        description=(
            "Offline phishing/scam message analyzer for Indonesian and "
            "English SMS/WhatsApp/email text. Your text never leaves "
            "this machine."
        ),
    )
    parser.add_argument("--version", action="version",
                        version=f"scamshield {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Analyze a message")
    check.add_argument("text", nargs="?", help="Message text to analyze")
    check.add_argument("--file", metavar="PATH",
                       help="Read the message from a UTF-8 text file")
    check.add_argument("--json", action="store_true",
                       help="Output the result as JSON")
    return parser


def _read_input(args: argparse.Namespace) -> str:
    if args.file:
        path = Path(args.file)
        try:
            data = path.read_bytes()
        except OSError as exc:
            raise ValueError(f"cannot read file: {exc}") from exc
        if len(data) > MAX_INPUT_BYTES:
            raise ValueError(
                f"input exceeds the {MAX_INPUT_BYTES // 1000} KB size limit"
            )
        return data.decode("utf-8", errors="replace")
    if args.text is None:
        raise ValueError("provide message text or --file PATH")
    return args.text


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        try:
            text = _read_input(args)
            result = analyze(text)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

        if args.json:
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
        else:
            print(f"Score: {result.score}/100")
            print(f"Risk level: {result.risk_level}")
            if result.findings:
                print("Findings:")
                for finding in result.findings:
                    print(f"  - [{finding.severity}] {finding.message} "
                          f"(+{finding.score})")
            else:
                print("Findings: none")
            print("Note: heuristic aid only — not a guarantee that a "
                  "message is safe or unsafe.")
        return 2 if result.risk_level in ("high", "critical") else 0

    parser.print_help()  # pragma: no cover - argparse enforces subcommand
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
