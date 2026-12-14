"""Local report renderers. HTML values are always escaped."""

from __future__ import annotations

import html
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .analyzer import Analysis


def payload(result: Analysis) -> dict:
    return {
        "tool": "LogWhisper",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": result.source,
        "lines_analyzed": result.lines,
        "severity_counts": dict(result.severity_counts),
        "error_groups": [
            asdict(group)
            for group in sorted(result.groups.values(), key=lambda item: item.count, reverse=True)
        ],
        "events_truncated": max(0, result.lines - len(result.events)),
    }


def render_json(result: Analysis) -> str:
    return json.dumps(payload(result), indent=2, ensure_ascii=False) + "\n"


def render_txt(result: Analysis) -> str:
    data = payload(result)
    lines = [
        "LogWhisper Analysis",
        "=" * 20,
        f"Source: {data['source']}",
        f"Lines analyzed: {data['lines_analyzed']}",
        "",
        "Severity counts:",
    ]
    lines.extend(f"  {level}: {count}" for level, count in sorted(data["severity_counts"].items()))
    lines.extend(["", "Recurring events:"])
    groups = data["error_groups"]
    if not groups:
        lines.append("  No warnings, errors, or critical events found.")
    for group in groups:
        lines.append(f"  [{group['count']}x] {group['error_type']}: {group['fingerprint']}")
        if group["first_seen"]:
            lines.append(f"    First: {group['first_seen']} | Last: {group['last_seen']}")
        for sample in group["samples"]:
            lines.append(f"    Sample: {sample}")
    if data["events_truncated"]:
        lines.extend(
            [
                "",
                "Note: Detailed event retention capped; "
                f"{data['events_truncated']} matching event(s) omitted.",
            ]
        )
    return "\n".join(lines) + "\n"


def render_html(result: Analysis) -> str:
    data = payload(result)
    esc = html.escape
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><ul>{}</ul></td></tr>".format(
            group["count"],
            esc(group["error_type"]),
            esc(group["first_seen"] or "—"),
            esc(group["last_seen"] or "—"),
            "".join(f"<li>{esc(sample)}</li>" for sample in group["samples"]),
        )
        for group in data["error_groups"]
    )
    if not rows:
        rows = '<tr><td colspan="5">No warnings, errors, or critical events found.</td></tr>'
    counts = " ".join(
        f"<li>{esc(level)}: {count}</li>"
        for level, count in sorted(data["severity_counts"].items())
    )
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogWhisper report</title><style>
body{{font:16px system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;
color:#202938}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #d7dce3;padding:.65rem;text-align:left;vertical-align:top}}
th{{background:#f0f3f7}}code{{overflow-wrap:anywhere}}li{{margin:.25rem 0}}
</style></head><body><h1>LogWhisper analysis</h1>
<p><strong>Source:</strong> <code>{source}</code> &nbsp;
<strong>Lines analyzed:</strong> {lines}</p>
<h2>Severity counts</h2><ul>{counts}</ul><h2>Recurring events</h2>
<table><thead><tr><th>Count</th><th>Type</th><th>First seen</th>
<th>Last seen</th><th>Sanitized samples</th></tr></thead>
<tbody>{rows}</tbody></table>
<p>Generated locally by LogWhisper. Events retained beyond the detail limit: {truncated}.</p>
</body></html>
""".format(
        source=esc(data["source"]),
        lines=data["lines_analyzed"],
        counts=counts,
        rows=rows,
        truncated=data["events_truncated"],
    )


def write_report(result: Analysis, output: Path, format_name: str) -> None:
    renderers = {"txt": render_txt, "json": render_json, "html": render_html}
    content = renderers[format_name](result)
    # Exclusive-create avoids clobbering existing files; write into the caller-selected location.
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write(content)
