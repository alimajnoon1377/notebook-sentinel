from __future__ import annotations

import argparse
import sys
from pathlib import Path

from notebook_sentinel.config import load_config
from notebook_sentinel.models import SEVERITY_ORDER, Severity
from notebook_sentinel.reporters import REPORTERS
from notebook_sentinel.scanner import scan_path


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "scan":
        return scan_command(args)
    parser.print_help()
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="notebook-sentinel",
        description="Cell-aware security audit for Jupyter notebooks before you run them.",
    )
    subparsers = parser.add_subparsers(dest="command")
    scan = subparsers.add_parser("scan", help="Scan a notebook file or directory.")
    scan.add_argument("path", help="Path to a .ipynb file or directory.")
    scan.add_argument("--format", choices=sorted(REPORTERS), default="markdown", help="Report format.")
    scan.add_argument("--output", "-o", help="Write report to a file.")
    scan.add_argument("--config", "-c", help="Path to notebook-sentinel.yml.")
    scan.add_argument("--fail-on", choices=[s.value for s in Severity], help="Exit non-zero when risk reaches severity.")
    scan.add_argument("--max-score", type=int, help="Exit non-zero when risk score is greater than this value.")
    return parser


def scan_command(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    results = scan_path(args.path, args.config)
    output = REPORTERS[args.format](results)

    if args.output:
        Path(args.output).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)

    fail_on = args.fail_on or config.get("risk", {}).get("fail_on")
    max_score = args.max_score
    if max_score is None:
        max_score = config.get("risk", {}).get("max_score")

    if should_fail(results, fail_on, max_score):
        return 1
    return 0


def should_fail(results, fail_on: str | None, max_score: int | None) -> bool:
    if max_score is not None and any(result.risk_score > int(max_score) for result in results):
        return True
    if fail_on:
        threshold = SEVERITY_ORDER[Severity(fail_on)]
        return any(SEVERITY_ORDER[result.risk_level] >= threshold for result in results)
    return False


if __name__ == "__main__":
    raise SystemExit(main())
