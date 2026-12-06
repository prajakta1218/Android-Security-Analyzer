"""
app.py

NVID — Android Security Intelligence Platform.
Flask application entry point.

Routes
------
GET  /                     NVID welcome / landing page
GET  /dashboard            Dashboard (overview of all scan data)
GET  /scan                 Single APK upload page
POST /analyze              Run single-APK analysis
GET  /batch                Batch upload page
POST /batch/analyze        Run multi-APK analysis
GET  /history              Persistent scan history
POST /history/clear        Clear all history
GET  /report/<id>/pdf      Download PDF for cached report
GET  /settings             Theme / appearance settings page
GET  /api/dashboard-stats  JSON summary for dashboard charts
"""

import os
import io
import uuid
import secrets
from datetime import datetime
from werkzeug.utils import secure_filename
from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, send_file, jsonify, session,
)

from analyzer.pipeline import analyze_apk, analyze_apk_batch
from analyzer.apk_extractor import APKAnalysisError
from analyzer.classifier import ModelNotTrainedError
from analyzer.pdf_report import generate_report_pdf
from analyzer import scan_history

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

ALLOWED_EXTENSIONS = {"apk"}
MAX_CONTENT_LENGTH = 100 * 1024 * 1024  # 100 MB

app = Flask(__name__)
# Use environment variable for secret key; fall back to a random dev secret
# Use environment variable for secret key; fall back to a random dev secret.
# Set SENTINEL_SECRET_KEY in your environment before deploying.
app.secret_key = os.environ.get("SENTINEL_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

# In-memory report cache: report_id -> full report dict
# PDFs can be generated within the same server session without re-running analysis.
REPORTS_CACHE: dict = {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def _risk_color_class(level: str) -> str:
    """Map risk level string to semantic CSS class name."""
    return {
        "Low": "risk-low",
        "Medium": "risk-medium",
        "High": "risk-high",
        "Critical": "risk-critical",
    }.get(level, "risk-low")


def _dashboard_stats() -> dict:
    """Compute dashboard statistics from the real scan history database."""
    scans = scan_history.get_all_scans(limit=500)
    total = len(scans)

    critical = sum(1 for s in scans if s.get("risk_level") == "Critical")
    high = sum(1 for s in scans if s.get("risk_level") == "High")
    medium = sum(1 for s in scans if s.get("risk_level") == "Medium")
    low = sum(1 for s in scans if s.get("risk_level") in ("Low", None) and s.get("prediction") == "Benign")
    malicious = sum(1 for s in scans if s.get("prediction") == "Malicious")
    benign = sum(1 for s in scans if s.get("prediction") == "Benign")

    # Activity over last 7 days (date -> count)
    from collections import defaultdict
    daily: dict = defaultdict(int)
    for s in scans:
        try:
            date_str = s["scanned_at"][:10]  # YYYY-MM-DD
            daily[date_str] += 1
        except Exception:
            pass

    recent = scans[:10]  # newest-first already
    avg_risk = round(sum(s["risk_score"] for s in scans) / total, 1) if total else 0

    return {
        "total": total,
        "malicious": malicious,
        "benign": benign,
        "critical": critical,
        "high": high,
        "medium": medium,
        "low": low,
        "avg_risk_score": avg_risk,
        "daily_activity": dict(daily),
        "recent": recent,
    }


# ---------------------------------------------------------------------------
# Template context processor — inject current year and csrf token
# ---------------------------------------------------------------------------

@app.context_processor
def inject_globals():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return {
        "current_year": datetime.utcnow().year,
        "csrf_token": session["_csrf_token"],
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET"])
def welcome():
    """NVID branded welcome / landing page."""
    return render_template("welcome.html")


@app.route("/dashboard", methods=["GET"])
def index():
    stats = _dashboard_stats()
    return render_template("dashboard.html", stats=stats, page="dashboard")


@app.route("/scan", methods=["GET"])
def scan_index():
    return render_template("upload.html", page="scan")


@app.route("/analyze", methods=["POST"])
def analyze():
    if "apk_file" not in request.files:
        flash("No file was selected. Please choose an APK file to upload.", "error")
        return redirect(url_for("scan_index"))

    file = request.files["apk_file"]

    if not file or file.filename == "":
        flash("No file was selected. Please choose an APK file to upload.", "error")
        return redirect(url_for("scan_index"))

    if not allowed_file(file.filename):
        flash("Invalid file type. Only .apk files are accepted.", "error")
        return redirect(url_for("scan_index"))

    safe_name = secure_filename(file.filename)
    temp_name = f"{uuid.uuid4().hex}_{safe_name}"
    temp_path = os.path.join(UPLOAD_DIR, temp_name)
    file.save(temp_path)

    try:
        report = analyze_apk(temp_path)

        new_id = scan_history.record_scan(report)
        previous = scan_history.get_previous_scan(report["package_name"], exclude_id=new_id)
        report["previous_scan"] = previous

        report_id = uuid.uuid4().hex
        REPORTS_CACHE[report_id] = report
        report["report_id"] = report_id

        return render_template("report.html", report=report, page="scan")

    except APKAnalysisError as e:
        flash(f"Could not analyze this file: {e}", "error")
        return redirect(url_for("scan_index"))

    except ModelNotTrainedError as e:
        flash(str(e), "error")
        return redirect(url_for("scan_index"))

    except Exception as e:
        flash(f"An unexpected error occurred: {e}", "error")
        return redirect(url_for("scan_index"))

    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)


@app.route("/report/<report_id>/pdf", methods=["GET"])
def download_pdf(report_id):
    # Validate report_id format to prevent path traversal
    if not report_id.isalnum() or len(report_id) > 64:
        flash("Invalid report identifier.", "error")
        return redirect(url_for("index"))

    report = REPORTS_CACHE.get(report_id)
    if report is None:
        flash("This report is no longer available. Please re-analyze the APK.", "error")
        return redirect(url_for("scan_index"))

    pdf_bytes = generate_report_pdf(report)
    pkg = secure_filename(report.get("package_name", "report"))
    filename = f"{pkg}_security_report.pdf"
    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


@app.route("/batch", methods=["GET"])
def batch_index():
    return render_template("batch_upload.html", page="batch")


@app.route("/batch/analyze", methods=["POST"])
def batch_analyze_route():
    files = request.files.getlist("apk_files")
    files = [f for f in files if f and f.filename]

    if not files:
        flash("No files were selected. Please choose one or more APK files.", "error")
        return redirect(url_for("batch_index"))

    temp_paths = []
    invalid_names = []
    for file in files:
        if not allowed_file(file.filename):
            invalid_names.append(file.filename)
            continue
        safe_name = secure_filename(file.filename)
        temp_name = f"{uuid.uuid4().hex}_{safe_name}"
        temp_path = os.path.join(UPLOAD_DIR, temp_name)
        file.save(temp_path)
        temp_paths.append(temp_path)

    if invalid_names:
        flash(f"Skipped non-APK file(s): {', '.join(invalid_names)}", "warning")

    if not temp_paths:
        flash("None of the selected files were valid .apk files.", "error")
        return redirect(url_for("batch_index"))

    try:
        results = analyze_apk_batch(temp_paths)
        for r in results:
            if not r.get("error"):
                scan_history.record_scan(r)
        return render_template("batch_report.html", results=results, page="batch")
    finally:
        for p in temp_paths:
            if os.path.exists(p):
                os.remove(p)


@app.route("/history", methods=["GET"])
def history():
    scans = scan_history.get_all_scans(limit=200)
    return render_template("history.html", scans=scans, page="history")


@app.route("/history/clear", methods=["POST"])
def history_clear():
    scan_history.clear_history()
    flash("Scan history has been cleared successfully.", "success")
    return redirect(url_for("history"))


@app.route("/settings", methods=["GET"])
def settings():
    return render_template("settings.html", page="settings")


@app.route("/api/dashboard-stats", methods=["GET"])
def api_dashboard_stats():
    """JSON endpoint for real-time dashboard chart data."""
    return jsonify(_dashboard_stats())


# ---------------------------------------------------------------------------
# Error handlers
# ---------------------------------------------------------------------------

@app.errorhandler(413)
def file_too_large(e):
    flash("The uploaded file exceeds the 100 MB limit.", "error")
    return redirect(url_for("scan_index"))


@app.errorhandler(404)
def not_found(e):
    return render_template("404.html", page=""), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("500.html", page=""), 500


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False, use_reloader=False)
