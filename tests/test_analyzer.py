import tempfile
import unittest
from pathlib import Path

from logwhisper.analyzer import analyze, fingerprint, iter_events, parse_line, redact


class ParsingTests(unittest.TestCase):
    def test_json_and_text_formats(self):
        self.assertEqual(
            parse_line('{"time":"2026-01-02T03:04:05Z","level":"fatal","msg":"bad"}'),
            ("2026-01-02T03:04:05+00:00", "CRITICAL", "bad"),
        )
        timestamp, severity, message = parse_line("2026-01-02 03:04:05 ERROR failed")
        self.assertEqual((timestamp, severity), ("2026-01-02T03:04:05", "ERROR"))
        self.assertEqual(message, "failed")

    def test_redacts_common_secrets(self):
        text = redact("password=hunter2 Authorization: abc Bearer abc.def ghp_" + "a" * 30)
        for secret in ("hunter2", "Authorization: abc", "Bearer abc", "ghp_"):
            self.assertNotIn(secret, text)
        self.assertGreaterEqual(text.count("[REDACTED]"), 4)

    def test_numeric_fingerprints_group(self):
        self.assertEqual(fingerprint("failed id=123"), fingerprint("failed id=987"))

    def test_multiline_and_line_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.log"
            path.write_text(
                "2026-01-01 ERROR BrokenError: no\n  at code.py:3\n" + "x" * 90 + "\n",
                encoding="utf-8",
            )
            events = list(iter_events(path, max_line_bytes=64))
            self.assertEqual(len(events), 2)
            self.assertIn("at code.py:3", events[0].message)
            self.assertIn("exceeds maximum", events[1].message)

    def test_filters_counts_and_grouping(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "app.log"
            path.write_text(
                "2026-01-01 ERROR ValueError: bad 1\n2026-01-02 ERROR ValueError: bad 2\n"
                "2026-01-03 WARNING unrelated\n",
                encoding="utf-8",
            )
            result = analyze(path, severities={"ERROR"}, date_from="2026-01-02")
            self.assertEqual(result.lines, 1)
            self.assertEqual(sum(group.count for group in result.groups.values()), 1)
            self.assertEqual(result.severity_counts["ERROR"], 1)


if __name__ == "__main__":
    unittest.main()
