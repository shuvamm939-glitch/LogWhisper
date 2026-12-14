import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from logwhisper.analyzer import analyze
from logwhisper.cli import main
from logwhisper.reports import render_html, render_json, render_txt, write_report


class ReportTests(unittest.TestCase):
    def test_reports_are_valid_and_html_escaped(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "input.log"
            source.write_text(
                "2026-01-01 ERROR XError: <script>alert(1)</script> password=secret\n",
                encoding="utf-8",
            )
            result = analyze(source)
            self.assertEqual(json.loads(render_json(result))["lines_analyzed"], 1)
            self.assertNotIn("<script>", render_html(result))
            self.assertNotIn("secret", render_txt(result))
            output = Path(directory) / "report.json"
            write_report(result, output, "json")
            with self.assertRaises(FileExistsError):
                write_report(result, output, "json")

    def test_cli_json_stdout_and_directory_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.log").write_text("2026-01-01 ERROR AError: broken\n", encoding="utf-8")
            (root / "b.log").write_text("2026-01-02 WARNING warning\n", encoding="utf-8")
            with patch("sys.stdout") as stdout:
                self.assertEqual(main([str(root), "--format", "json"]), 0)
                output = "".join(call.args[0] for call in stdout.write.call_args_list)
            data = json.loads(output)
            self.assertEqual(data["lines_analyzed"], 2)
            self.assertEqual(data["source"], "2 input files")

    def test_cli_rejects_invalid_date(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "a.log"
            path.write_text("INFO ok\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as caught:
                main([str(path), "--from-date", "yesterday"])
            self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
