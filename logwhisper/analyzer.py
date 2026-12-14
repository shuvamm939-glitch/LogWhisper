"""Streaming parsing and aggregation for common application log formats."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

SEVERITIES = ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "UNKNOWN")
_LEVEL_RE = re.compile(r"\b(critical|fatal|error|err|warning|warn|info|debug|trace)\b", re.I)
_ISO_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)?)\b")
_SYSLOG_RE = re.compile(
    r"\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d\d:\d\d:\d\d\b"
)
_SECRET_PATTERNS = (
    re.compile(
        r"(?i)(\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth(?:orization)?|client[_-]?secret)\b\s*[:=]\s*)([^\s,;]+)"
    ),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"),
)
_WORD_RE = re.compile(r"\b0x[0-9a-f]+\b|\b\d+\b", re.I)
_SPACE_RE = re.compile(r"\s+")


def redact(text: str) -> str:
    """Redact common credential forms before text is retained or exported."""
    for pattern in _SECRET_PATTERNS:
        if pattern.groups:
            text = pattern.sub(r"\1[REDACTED]", text)
        else:
            text = pattern.sub("[REDACTED]", text)
    return text


def normalize_severity(value: str | None) -> str:
    if not value:
        return "UNKNOWN"
    value = value.upper()
    if value in {"FATAL", "CRITICAL"}:
        return "CRITICAL"
    if value in {"ERR", "ERROR"}:
        return "ERROR"
    if value in {"WARN", "WARNING"}:
        return "WARNING"
    if value in {"INFO", "DEBUG", "TRACE"}:
        return "DEBUG" if value == "TRACE" else value
    return "UNKNOWN"


def _timestamp(value: str | None) -> str | None:
    if not value:
        return None
    candidate = value.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(candidate).isoformat()
    except ValueError:
        return value


def parse_line(line: str) -> tuple[str | None, str, str]:
    """Return timestamp, normalized severity and message from one line."""
    line = line.rstrip("\r\n")
    try:
        item = json.loads(line)
        if isinstance(item, dict):
            ts = item.get("timestamp", item.get("time", item.get("@timestamp")))
            level = item.get("level", item.get("severity"))
            message = item.get("message", item.get("msg", line))
            return (
                _timestamp(str(ts) if ts is not None else None),
                normalize_severity(str(level) if level else None),
                redact(str(message)),
            )
    except (json.JSONDecodeError, RecursionError):
        pass
    ts_match = _ISO_RE.search(line)
    timestamp = _timestamp(ts_match.group(1)) if ts_match else None
    level_match = _LEVEL_RE.search(line)
    severity = normalize_severity(level_match.group(1) if level_match else None)
    message = line
    if ts_match:
        message = message.replace(ts_match.group(1), "", 1)
    if level_match:
        message = message.replace(level_match.group(1), "", 1)
    if not timestamp:
        syslog = _SYSLOG_RE.search(line)
        if syslog:
            timestamp = syslog.group(0)
            message = message.replace(timestamp, "", 1)
    return timestamp, severity, redact(message.strip(" []:-\t") or line)


def error_type(message: str) -> str:
    match = re.search(r"\b([A-Za-z_][\w.]*?(?:Error|Exception|Fault|Failure))\b", message)
    return match.group(1) if match else "General"


def fingerprint(message: str) -> str:
    """Produce a stable grouping key while removing volatile numbers."""
    normalized = _WORD_RE.sub("#", message.splitlines()[0].lower())
    return _SPACE_RE.sub(" ", normalized).strip()[:240] or "(empty message)"


@dataclass
class Event:
    timestamp: str | None
    severity: str
    message: str


@dataclass
class ErrorGroup:
    fingerprint: str
    error_type: str
    count: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    samples: list[str] = field(default_factory=list)

    def add(self, event: Event, sample_limit: int) -> None:
        self.count += 1
        self.first_seen = self.first_seen or event.timestamp
        self.last_seen = event.timestamp or self.last_seen
        if len(self.samples) < sample_limit and event.message not in self.samples:
            self.samples.append(event.message[:1000])


@dataclass
class Analysis:
    source: str
    lines: int = 0
    scanned_lines: int = 0
    severity_counts: Counter[str] = field(default_factory=Counter)
    groups: dict[str, ErrorGroup] = field(default_factory=dict)
    events: list[Event] = field(default_factory=list)
    activity_counts: Counter[str] = field(default_factory=Counter)
    group_severities: dict[str, Counter[str]] = field(default_factory=dict)
    event_limit: int = 1000
    sample_limit: int = 3
    group_limit: int = 10000

    def consume(self, event: Event) -> None:
        self.lines += 1
        self.severity_counts[event.severity] += 1
        if event.timestamp:
            bucket = event.timestamp[:13] if len(event.timestamp) >= 13 else event.timestamp[:10]
            self.activity_counts[bucket] += 1
        if event.severity in {"CRITICAL", "ERROR", "WARNING"}:
            key = fingerprint(event.message)
            group = self.groups.get(key)
            if group is None:
                if len(self.groups) >= self.group_limit:
                    key = "[additional unique patterns omitted]"
                    group = self.groups.get(key)
                    if group is None:
                        group = self.groups[key] = ErrorGroup(key, "Other")
                else:
                    group = self.groups[key] = ErrorGroup(key, error_type(event.message))
            group.add(event, self.sample_limit)
            self.group_severities.setdefault(key, Counter())[event.severity] += 1
        if len(self.events) < self.event_limit:
            self.events.append(event)


def iter_events(path: Path, *, max_line_bytes: int = 1_000_000) -> Iterator[Event]:
    """Read UTF-8 (or replacement-decoded) log lines without loading the file."""
    previous: Event | None = None
    with path.open("r", encoding="utf-8", errors="replace", newline="") as stream:
        while True:
            raw = stream.readline(max_line_bytes + 1)
            if not raw:
                break
            oversized = len(raw.encode("utf-8", errors="replace")) > max_line_bytes
            if oversized:
                while not raw.endswith("\n"):
                    raw = stream.readline(max_line_bytes + 1)
                    if not raw:
                        break
                timestamp, severity, message = (
                    None,
                    "WARNING",
                    "[line omitted: exceeds maximum line size]",
                )
            else:
                timestamp, severity, message = parse_line(raw)
            if (
                raw[:1].isspace()
                and previous is not None
                and previous.severity in {"ERROR", "CRITICAL"}
            ):
                previous.message = (previous.message + "\n" + redact(raw.strip()))[:5000]
                continue
            event = Event(timestamp, severity, message[:5000])
            if previous is not None:
                yield previous
            previous = event
    if previous is not None:
        yield previous


def analyze(
    path: Path,
    *,
    severities: set[str] | None = None,
    keyword: str | None = None,
    error_type_filter: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    event_limit: int = 1000,
    sample_limit: int = 3,
    group_limit: int = 10000,
) -> Analysis:
    result = Analysis(
        redact(path.name),
        event_limit=event_limit,
        sample_limit=sample_limit,
        group_limit=group_limit,
    )
    lower_keyword = keyword.casefold() if keyword else None
    for event in iter_events(path):
        result.scanned_lines += 1
        if severities and event.severity not in severities:
            continue
        if lower_keyword and lower_keyword not in event.message.casefold():
            continue
        if (
            error_type_filter
            and error_type_filter.casefold() not in error_type(event.message).casefold()
        ):
            continue
        if date_from and (not event.timestamp or event.timestamp[:10] < date_from):
            continue
        if date_to and (not event.timestamp or event.timestamp[:10] > date_to):
            continue
        result.consume(event)
    return result


def filtered_paths(path: Path, recursive: bool = False) -> Iterable[Path]:
    """Yield regular files under a user-selected directory, without following symlinks."""
    if path.is_file() and not path.is_symlink():
        yield path
    elif path.is_dir() and not path.is_symlink():
        iterator = path.rglob("*") if recursive else path.iterdir()
        for candidate in iterator:
            if candidate.is_file() and not candidate.is_symlink():
                yield candidate
