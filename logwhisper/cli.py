"""Command-line interface for LogWhisper."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from .analyzer import SEVERITIES, analyze, filtered_paths
from .reports import render_html, render_json, render_txt, write_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logwhisper", description="Analyze local application logs and find recurring issues."
    )
    parser.add_argument("path", type=Path, help="Log file or directory to scan")
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Scan subdirectories when PATH is a directory",
    )
    parser.add_argument(
        "--severity",
        action="append",
        choices=[s.lower() for s in SEVERITIES if s != "UNKNOWN"],
        help="Filter by severity (repeatable)",
    )
    parser.add_argument("--keyword", help="Only include lines containing this text")
    parser.add_argument("--error-type", help="Only include matching exception/error type")
    parser.add_argument("--from-date", help="Include dates on or after YYYY-MM-DD")
    parser.add_argument("--to-date", help="Include dates on or before YYYY-MM-DD")
    parser.add_argument(
        "--format",
        choices=("txt", "json", "html"),
        default="txt",
        help="Report format (default: txt)",
    )
    parser.add_argument(
        "-o", "--output", type=Path, help="Write report to a new file; refuses to overwrite"
    )
    parser.add_argument("--version", action="version", version=f"LogWhisper {__version__}")
    return parser


def _validate_date(value: str | None, option: str, parser: argparse.ArgumentParser) -> str | None:
    if value is None:
        return None
    from datetime import date

    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        parser.error(f"{option} must use YYYY-MM-DD")
    return None


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root = args.path
    if not root.exists():
        parser.error(f"input path does not exist: {root}")
    if root.is_symlink():
        parser.error("refusing to scan a symbolic link")
    if not (root.is_file() or root.is_dir()):
        parser.error("input path must be a regular file or directory")
    paths = sorted(filtered_paths(root, args.recursive))
    if not paths:
        parser.error("no regular files found at input path")
    from_date = _validate_date(args.from_date, "--from-date", parser)
    to_date = _validate_date(args.to_date, "--to-date", parser)
    if from_date and to_date and from_date > to_date:
        parser.error("--from-date must be on or before --to-date")
    results = []
    try:
        for path in paths:
            results.append(
                analyze(
                    path,
                    severities={value.upper() for value in args.severity}
                    if args.severity
                    else None,
                    keyword=args.keyword,
                    error_type_filter=args.error_type,
                    date_from=from_date,
                    date_to=to_date,
                )
            )
        report = results[0] if len(results) == 1 else _combine(results)
        if args.output:
            if args.output.is_symlink():
                parser.error("refusing to write through a symbolic link")
            write_report(report, args.output, args.format)
        else:
            sys.stdout.write(
                {"txt": render_txt, "json": render_json, "html": render_html}[args.format](report)
            )
    except (OSError, UnicodeError) as exc:
        parser.error(f"could not read input or write report: {exc}")
    return 0


def _combine(results):
    from .analyzer import Analysis

    combined = Analysis(f"{len(results)} input files")
    for result in results:
        combined.lines += result.lines
        combined.scanned_lines += result.scanned_lines
        combined.severity_counts.update(result.severity_counts)
        combined.activity_counts.update(result.activity_counts)
        for key, counts in result.group_severities.items():
            combined.group_severities.setdefault(key, Counter()).update(counts)
        for key, group in result.groups.items():
            current = combined.groups.get(key)
            if current is None:
                combined.groups[key] = group
            else:
                current.count += group.count
                current.first_seen = min(
                    filter(None, (current.first_seen, group.first_seen)), default=None
                )
                current.last_seen = max(
                    filter(None, (current.last_seen, group.last_seen)), default=None
                )
                for sample in group.samples:
                    if sample not in current.samples and len(current.samples) < 3:
                        current.samples.append(sample)
        combined.events.extend(result.events[: max(0, combined.event_limit - len(combined.events))])
    return combined


if __name__ == "__main__":
    raise SystemExit(main())
