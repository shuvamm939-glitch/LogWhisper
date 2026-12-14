import io
import re
import unittest

from logwhisper.web import create_app


class WebTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-secret-key",
                "MAX_UPLOAD_BYTES": 1024,
                "MAX_CONTENT_LENGTH": 128 * 1024,
            }
        )
        self.client = self.app.test_client()
        response = self.client.get("/analyze")
        self.assertEqual(response.status_code, 200)
        token = re.search(rb'<meta name="csrf-token" content="([^"]+)"', response.data)
        self.assertIsNotNone(token)
        self.csrf = token.group(1).decode()

    def upload(self, filename="events.log", content=None, **fields):
        if content is None:
            content = (
                b"2026-12-14T10:00:00Z ERROR TimeoutError: needle id=42\n"
                b"2026-12-14T10:01:00Z ERROR TimeoutError: needle id=43\n"
                b"2026-12-15T10:00:00Z WARNING different message\n"
            )
        return self.client.post(
            "/api/analyze",
            data={"file": (io.BytesIO(content), filename), **fields},
            headers={"X-CSRF-Token": self.csrf},
            content_type="multipart/form-data",
        )

    def test_pages_render_and_include_local_security_headers(self):
        for path in ("/", "/analyze", "/explorer", "/reports", "/settings"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 200, path)
            self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
            self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
            self.assertIn(b"LogWhisper", response.data)
        for asset in (
            "/static/css/style.css",
            "/static/js/app.js",
            "/static/favicon.svg",
        ):
            asset_response = self.client.get(asset)
            self.assertEqual(asset_response.status_code, 200)
            asset_response.close()

    def test_csrf_is_required(self):
        response = self.client.post(
            "/api/analyze",
            data={"file": (io.BytesIO(b"ERROR bad"), "a.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("could not be verified", response.json["error"])

    def test_upload_filters_and_real_metrics(self):
        response = self.upload(
            severity="ERROR",
            keyword="needle",
            from_date="2026-12-14",
            to_date="2026-12-14",
        )
        self.assertEqual(response.status_code, 201, response.get_data(as_text=True))
        data = response.json
        self.assertEqual(data["scanned_lines"], 3)
        self.assertEqual(data["matched_lines"], 2)
        self.assertEqual(data["severity_counts"], {"ERROR": 2})
        self.assertEqual(data["error_groups"][0]["count"], 2)
        self.assertEqual(data["error_groups"][0]["severity"], "ERROR")
        self.assertEqual(data["error_groups"][0]["severity_counts"], {"ERROR": 2})
        self.assertEqual(len(data["error_groups"][0]["samples"]), 2)
        self.assertEqual(len(data["activity"]), 1)
        self.assertNotIn("upload-", data["source"])

    def test_dashboard_and_recent_history_use_scan_results(self):
        uploaded = self.upload()
        self.assertEqual(uploaded.status_code, 201)
        response = self.client.get("/")
        self.assertIn(b"Events scanned", response.data)
        self.assertIn(b"Recent analyses", response.data)
        self.assertIn(b"events.log", response.data)
        self.assertIn(b"5", response.data)

    def test_invalid_content_options_and_size_are_rejected(self):
        bad_extension = self.upload(filename="events.exe")
        self.assertEqual(bad_extension.status_code, 400)
        empty = self.upload(content=b"")
        self.assertEqual(empty.status_code, 400)
        binary = self.upload(content=b"\x00\x01", filename="binary.log")
        self.assertEqual(binary.status_code, 400)
        oversized = self.upload(content=b"x" * 2048)
        self.assertEqual(oversized.status_code, 413)
        bad_date = self.upload(from_date="yesterday")
        self.assertEqual(bad_date.status_code, 400)
        bad_severity = self.upload(severity="ADMIN")
        self.assertEqual(bad_severity.status_code, 400)
        long_keyword = self.upload(keyword="x" * 501)
        self.assertEqual(long_keyword.status_code, 400)

    def test_group_severity_summary_tracks_mixed_severities(self):
        response = self.upload(
            content=(b"2026-12-14 ERROR recurring 1\n2026-12-14 WARNING recurring 2\n")
        )
        self.assertEqual(response.status_code, 201)
        group = response.json["error_groups"][0]
        self.assertEqual(group["count"], 2)
        self.assertEqual(group["severity_counts"], {"ERROR": 1, "WARNING": 1})
        self.assertIn("Warning: 1", group["severity_summary"])

    def test_traversal_filename_and_html_payload_are_escaped(self):
        response = self.upload(
            filename=r"..\..\evil<script>.log",
            content=b"2026-12-14 ERROR XError: <script>alert(1)</script>\n",
        )
        self.assertEqual(response.status_code, 201)
        data = response.json
        self.assertEqual(data["source"], "evil<script>.log")
        page = self.client.get(f"/explorer?id={data['id']}")
        text = page.get_data(as_text=True)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertNotIn("<script>alert(1)</script>", text)
        self.assertIn("evil&lt;script&gt;.log", text)
        report = self.client.get(f"/api/reports/{data['id']}/html")
        self.assertNotIn(b"<script>alert(1)</script>", report.data)

    def test_report_formats_download_and_metadata(self):
        result = self.upload()
        analysis_id = result.json["id"]
        for format_name, content_type in (
            ("txt", "text/plain"),
            ("json", "application/json"),
            ("html", "text/html"),
        ):
            response = self.client.get(f"/api/reports/{analysis_id}/{format_name}")
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.mimetype.startswith(content_type))
            self.assertIn("attachment", response.headers["Content-Disposition"])
            if format_name == "html":
                self.assertNotIn(b"<script>alert(1)</script>", response.data)
        preview = self.client.get(f"/api/reports/{analysis_id}/preview")
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.json["scanned_lines"], 3)


if __name__ == "__main__":
    unittest.main()
