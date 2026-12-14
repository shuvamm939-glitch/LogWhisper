"""Local-first Flask interface backed by LogWhisper's existing analyzer."""

from __future__ import annotations

import hmac
import re
import secrets
import tempfile
import threading
from collections import Counter
from datetime import date, datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    abort,
    jsonify,
    render_template,
    request,
    send_file,
    session,
)
from werkzeug.exceptions import HTTPException, RequestEntityTooLarge

from .analyzer import SEVERITIES, Analysis, analyze, redact
from .reports import payload, render_html, render_json, render_txt

MAX_UPLOAD_BYTES = 32 * 1024 * 1024
ALLOWED_EXTENSIONS = {".log", ".txt", ".json"}
REPORT_RENDERERS = {"txt": render_txt, "json": render_json, "html": render_html}
SEVERITY_ORDER = ("CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "UNKNOWN")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def create_app(config: dict[str, Any] | None = None) -> Flask:
    """Create a Flask app. Bind it to loopback for local/private use."""
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_mapping(
        SECRET_KEY=secrets.token_hex(32),
        MAX_UPLOAD_BYTES=MAX_UPLOAD_BYTES,
        MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES + 256 * 1024,
        HISTORY_LIMIT=5,
        WEB_EVENT_LIMIT=500,
        WEB_SAMPLE_LIMIT=2,
        WEB_GROUP_LIMIT=1000,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config:
        app.config.update(config)
    analyses: dict[str, Analysis] = {}
    analysis_created: dict[str, str] = {}
    analysis_lock = threading.RLock()

    def csrf_token() -> str:
        token = session.get("csrf_token")
        if not token:
            token = session["csrf_token"] = secrets.token_urlsafe(32)
        return token

    @app.context_processor
    def inject_template_values() -> dict[str, Any]:
        return {"csrf_token": csrf_token(), "app_name": "LogWhisper"}

    @app.before_request
    def enforce_csrf() -> None:
        if request.method != "POST":
            return
        expected = session.get("csrf_token", "")
        supplied = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token", "")
        if not expected or not supplied or not hmac.compare_digest(expected, supplied):
            abort(
                400,
                description="The request could not be verified. Refresh the page and try again.",
            )

    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'none'; form-action 'self'",
        )
        return response

    def latest_analysis() -> tuple[str, Analysis] | tuple[None, None]:
        with analysis_lock:
            if not analyses:
                return None, None
            return next(reversed(analyses.items()))

    def get_analysis(analysis_id: str) -> Analysis:
        with analysis_lock:
            result = analyses.get(analysis_id)
        if result is None:
            abort(404, description="That analysis is no longer available.")
        return result

    def analysis_response(analysis_id: str, result: Analysis) -> dict[str, Any]:
        data = payload(result)
        data["generated_at"] = analysis_created.get(analysis_id, data["generated_at"])
        group_severities: dict[str, Counter[str]] = result.group_severities
        groups = []
        for group in data["error_groups"]:
            counts = group_severities.get(group["fingerprint"], Counter())
            groups.append(
                {
                    **group,
                    "severity": max(
                        SEVERITY_ORDER[:-1],
                        key=lambda level: counts.get(level, 0),
                        default="UNKNOWN",
                    ),
                    "severity_counts": dict(counts),
                    "severity_summary": [
                        f"{level.title()}: {count}" for level, count in sorted(counts.items())
                    ],
                }
            )
        return {
            "id": analysis_id,
            "source": result.source,
            "generated_at": data["generated_at"],
            "scanned_lines": result.scanned_lines,
            "matched_lines": result.lines,
            "severity_counts": dict(result.severity_counts),
            "error_groups": groups,
            "group_limit_reached": "[additional unique patterns omitted]" in result.groups,
            "events_truncated": max(0, result.lines - len(result.events)),
            "events": [
                {"timestamp": event.timestamp, "severity": event.severity, "message": event.message}
                for event in result.events
            ],
            "activity": [
                {"time": bucket, "count": count}
                for bucket, count in sorted(result.activity_counts.items())[-24:]
            ],
        }

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(_error):
        message = (
            f"The upload exceeds the {app.config['MAX_UPLOAD_BYTES'] // (1024 * 1024)} MiB limit."
        )
        if request.path.startswith("/api/"):
            return jsonify(error=message), 413
        return render_template("error.html", title="Upload too large", message=message), 413

    @app.get("/")
    def dashboard():
        analysis_id, result = latest_analysis()
        with analysis_lock:
            history = [
                analysis_response(item_id, item) for item_id, item in reversed(analyses.items())
            ]
        return render_template(
            "dashboard.html",
            current_page="overview",
            analysis_id=analysis_id,
            data=analysis_response(analysis_id, result) if result else None,
            history=history,
            severity_order=SEVERITY_ORDER,
        )

    @app.get("/analyze")
    def analyze_page():
        return render_template(
            "analyze.html",
            current_page="analyze",
            severities=[item for item in SEVERITIES if item != "UNKNOWN"],
            max_upload_mb=app.config["MAX_UPLOAD_BYTES"] // (1024 * 1024),
        )

    @app.get("/explorer")
    def explorer():
        analysis_id = request.args.get("id")
        result = get_analysis(analysis_id) if analysis_id else latest_analysis()[1]
        if analysis_id is None:
            analysis_id = latest_analysis()[0]
        data = analysis_response(analysis_id, result) if result and analysis_id else None
        return render_template("explorer.html", current_page="explorer", data=data)

    @app.get("/reports")
    def reports_page():
        with analysis_lock:
            items = [
                analysis_response(analysis_id, result)
                for analysis_id, result in reversed(analyses.items())
            ]
        return render_template("reports.html", current_page="reports", analyses=items)

    @app.get("/settings")
    def settings_page():
        return render_template(
            "settings.html",
            current_page="settings",
            max_upload_mb=app.config["MAX_UPLOAD_BYTES"] // (1024 * 1024),
            event_limit=app.config["WEB_EVENT_LIMIT"],
            sample_limit=app.config["WEB_SAMPLE_LIMIT"],
            group_limit=app.config["WEB_GROUP_LIMIT"],
            history_limit=app.config["HISTORY_LIMIT"],
        )

    @app.get("/api/analysis/<analysis_id>")
    def analysis_api(analysis_id: str):
        return jsonify(analysis_response(analysis_id, get_analysis(analysis_id)))

    @app.post("/api/analyze")
    def analyze_upload():
        uploaded = request.files.get("file")
        if uploaded is None or not uploaded.filename:
            return jsonify(error="Choose a log file to analyze."), 400
        # Normalize both POSIX and Windows separators before checking just the extension.
        display_name = uploaded.filename.replace("\\", "/").rsplit("/", 1)[-1].lstrip(".")
        extension = Path(display_name).suffix.lower()
        if extension not in ALLOWED_EXTENSIONS:
            return jsonify(error="Upload a .log, .txt, or .json log file."), 400
        if not display_name:
            display_name = f"upload{extension}"
        try:
            severities = {value.upper() for value in request.form.getlist("severity")}
            allowed = set(SEVERITY_ORDER)
            if not severities.issubset(allowed):
                return jsonify(error="One or more severity filters are not supported."), 400
            keyword = request.form.get("keyword", "").strip()
            error_type_filter = request.form.get("error_type", "").strip()
            if len(keyword) > 500:
                return jsonify(error="Keyword filters must be 500 characters or fewer."), 400
            if len(error_type_filter) > 100:
                return jsonify(error="Error type filters must be 100 characters or fewer."), 400
            date_from = _validated_date(request.form.get("from_date", ""), "Start date")
            date_to = _validated_date(request.form.get("to_date", ""), "End date")
            if date_from and date_to and date_from > date_to:
                return jsonify(error="Start date must be on or before end date."), 400
        except ValueError as exc:
            return jsonify(error=str(exc)), 400

        byte_limit = int(app.config["MAX_UPLOAD_BYTES"])
        try:
            with tempfile.TemporaryDirectory(prefix="logwhisper-") as temporary_directory:
                temporary_path = (
                    Path(temporary_directory) / f"upload-{secrets.token_hex(16)}{extension}"
                )
                total = 0
                with temporary_path.open("xb") as destination:
                    while chunk := uploaded.stream.read(64 * 1024):
                        total += len(chunk)
                        if total > byte_limit:
                            return jsonify(
                                error=(
                                    "The upload exceeds the "
                                    f"{byte_limit // (1024 * 1024)} MiB limit."
                                )
                            ), 413
                        destination.write(chunk)
                if total == 0:
                    return jsonify(error="The selected file is empty."), 400
                with temporary_path.open("rb") as source:
                    sample = source.read(4096)
                if b"\x00" in sample:
                    return jsonify(error="The selected file does not look like a text log."), 400
                result = analyze(
                    temporary_path,
                    severities=severities or None,
                    keyword=keyword or None,
                    error_type_filter=error_type_filter or None,
                    date_from=date_from,
                    date_to=date_to,
                    event_limit=int(app.config["WEB_EVENT_LIMIT"]),
                    sample_limit=int(app.config["WEB_SAMPLE_LIMIT"]),
                    group_limit=int(app.config["WEB_GROUP_LIMIT"]),
                )
                result.source = redact(display_name)[:255]
                analysis_id = secrets.token_urlsafe(18)
                with analysis_lock:
                    analyses[analysis_id] = result
                    analysis_created[analysis_id] = datetime.now(timezone.utc).isoformat()
                    while len(analyses) > int(app.config["HISTORY_LIMIT"]):
                        expired_id = next(iter(analyses))
                        del analyses[expired_id]
                        analysis_created.pop(expired_id, None)
                return jsonify(analysis_response(analysis_id, result)), 201
        except OSError:
            app.logger.exception("Temporary upload processing failed")
            return jsonify(
                error=(
                    "The uploaded log could not be processed. Check available disk space and retry."
                )
            ), 500

    @app.get("/api/reports/<analysis_id>/<format_name>")
    def download_report(analysis_id: str, format_name: str):
        renderer = REPORT_RENDERERS.get(format_name)
        if renderer is None:
            abort(404)
        result = get_analysis(analysis_id)
        content = renderer(result).encode("utf-8")
        mimetypes = {"txt": "text/plain", "json": "application/json", "html": "text/html"}
        return send_file(
            BytesIO(content),
            mimetype=mimetypes[format_name],
            as_attachment=True,
            download_name=f"logwhisper-report.{format_name}",
            max_age=0,
        )

    @app.get("/api/reports/<analysis_id>/preview")
    def report_preview(analysis_id: str):
        result = get_analysis(analysis_id)
        summary = payload(result)
        summary["generated_at"] = analysis_created.get(analysis_id, summary["generated_at"])
        summary["scanned_lines"] = result.scanned_lines
        summary["matched_lines"] = result.lines
        summary["report_formats"] = list(REPORT_RENDERERS)
        summary["activity_buckets"] = len(result.activity_counts)
        return jsonify(summary)

    @app.errorhandler(400)
    def bad_request(error):
        if request.path.startswith("/api/"):
            return jsonify(error=getattr(error, "description", "Invalid request.")), 400
        return render_template(
            "error.html",
            title="Request could not be verified",
            message=getattr(error, "description", "Refresh the page and try again."),
        ), 400

    @app.errorhandler(404)
    def not_found(error):
        message = getattr(error, "description", "The requested item is not available.")
        if request.path.startswith("/api/"):
            return jsonify(error=message), 404
        return render_template("error.html", title="Not found", message=message), 404

    @app.errorhandler(Exception)
    def unexpected_error(error):
        if isinstance(error, HTTPException):
            return error
        app.logger.exception("Unexpected request failure")
        message = "Something went wrong while processing the request. Please retry."
        if request.path.startswith("/api/"):
            return jsonify(error=message), 500
        return render_template("error.html", title="Request failed", message=message), 500

    return app


def _validated_date(value: str, label: str) -> str | None:
    if not value:
        return None
    if not DATE_RE.fullmatch(value):
        raise ValueError(f"{label} must use YYYY-MM-DD format.")
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError as exc:
        raise ValueError(f"{label} is not a valid calendar date.") from exc


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False, threaded=True)
