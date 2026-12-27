"""Command-line interface for agentguard-ci."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .engine import scan_repository, write_baseline
from .formatters import (
    format_html,
    format_json,
    format_markdown,
    format_sarif,
    format_text,
)
from .models import Severity
from .rules import RULES

_FAIL_MAP: dict[str, Severity | None] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "none": None,
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="Zero-dependency static security scanner for AI coding-agent configs, MCP servers, hooks, and CI workflows.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    sp_scan = sub.add_parser("scan", help="Scan a repository or single AI config file.")
    sp_scan.add_argument("path", nargs="?", default=".", help="Directory or file to scan (default: .).")
    sp_scan.add_argument(
        "--format",
        choices=("text", "json", "md", "sarif", "html"),
        default="text",
        help="Output format (default: text).",
    )
    sp_scan.add_argument("-o", "--output", help="Write formatted output to a file instead of stdout.")
    sp_scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="Exit with code 1 when any finding meets/exceeds this severity (default: high).",
    )
    sp_scan.add_argument("--baseline", help="JSON baseline file of accepted finding fingerprints.")
    sp_scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Relative directory/file prefix to skip (repeatable).",
    )

    sp_base = sub.add_parser("init-baseline", help="Write current findings to a baseline JSON file.")
    sp_base.add_argument("path", nargs="?", default=".", help="Directory or file to scan (default: .).")
    sp_base.add_argument("-o", "--output", default=".agentguard-baseline.json", help="Baseline output path.")
    sp_base.add_argument("--exclude", action="append", default=[], help="Relative path prefix to skip (repeatable).")

    sp_rules = sub.add_parser("rules", help="List all built-in security rules and OWASP LLM mappings.")
    sp_rules.add_argument("--json", action="store_true", help="Output rules catalog as JSON.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "rules":
            specs = [r.to_dict() for r in sorted(RULES.values(), key=lambda x: x.rule_id)]
            if args.json:
                print(json.dumps(specs, indent=2))
            else:
                print(f"agentguard-ci rules ({len(specs)} total)")
                print("-" * 72)
                for s in specs:
                    print(f"{s['rule_id']:<12} {s['severity']:<8} {s['owasp']:<11} {s['title']}")
            return 0

        if args.command == "init-baseline":
            res = scan_repository(args.path, excludes=args.exclude)
            out = write_baseline(res, args.output)
            print(f"Wrote baseline with {res.score}/100 ({len(res.findings)} finding(s)) to {out}")
            return 0

        if args.command == "scan":
            res = scan_repository(args.path, excludes=args.exclude, baseline_path=args.baseline)
            if args.format == "json":
                rendered = format_json(res)
            elif args.format == "md":
                rendered = format_markdown(res)
            elif args.format == "sarif":
                rendered = format_sarif(res, tool_version=__version__)
            elif args.format == "html":
                rendered = format_html(res)
            else:
                rendered = format_text(res)

            if args.output:
                out_path = Path(args.output)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(rendered + "\n", encoding="utf-8")
                print(f"Wrote {args.format} report ({res.score}/100, Grade {res.grade}) to {out_path}", file=sys.stderr)
            else:
                print(rendered)

            threshold = _FAIL_MAP[args.fail_on]
            if threshold is not None and res.has_at_or_above(threshold):
                return 1
            return 0

    except (FileNotFoundError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"agentguard error: {exc}", file=sys.stderr)
        return 2

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
