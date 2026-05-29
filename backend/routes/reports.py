# ─────────────────────────────────────────────────────────
#  Crucible — routes/reports.py
#  Updated with real PDF generation
# ─────────────────────────────────────────────────────────

import os
import sys
from flask import Blueprint, jsonify, request, send_file

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from database import (
    get_reports, get_all_findings,
    save_report, get_session,
)
from reports.pdf_generator import generate_both_reports

reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/api/reports", methods=["GET"])
def list_reports():
    session_id = request.args.get("session_id")
    reports    = get_reports(session_id)
    return jsonify({ "success": True, "count": len(reports), "data": reports })


@reports_bp.route("/api/reports/generate", methods=["POST"])
def generate_report():
    body = request.get_json()

    if not body or "session_id" not in body:
        return jsonify({
            "success": False,
            "error":   "Provide session_id in request body",
        }), 400

    session_id = body["session_id"]
    findings   = get_all_findings(session_id)
    session    = get_session(session_id)

    if not findings:
        return jsonify({
            "success": False,
            "error":   "No findings found for this session",
        }), 404

    session_name = session.get("name", "Crucible Scan") if session else "Crucible Scan"

    try:
        paths = generate_both_reports(findings, session_name)

        # Save report records to database
        if paths.get("redteam"):
            save_report(session_id, "redteam", paths["redteam"])
        if paths.get("soc_playbook"):
            save_report(session_id, "soc_playbook", paths["soc_playbook"])

        return jsonify({
            "success":      True,
            "message":      "Both reports generated successfully",
            "redteam":      os.path.basename(paths.get("redteam","")),
            "soc_playbook": os.path.basename(paths.get("soc_playbook","")),
        })

    except Exception as e:
        print(f"[Crucible][PDF] ERROR: {e}")
        return jsonify({
            "success": False,
            "error":   str(e),
        }), 500


@reports_bp.route("/api/reports/download/<filename>", methods=["GET"])
def download_report(filename):
    """Download a generated PDF report."""
    from config import OUTPUT_DIR
    filepath = os.path.join(OUTPUT_DIR, filename)

    if not os.path.exists(filepath):
        return jsonify({
            "success": False,
            "error":   "Report file not found",
        }), 404

    return send_file(
        filepath,
        as_attachment=True,
        download_name=filename,
        mimetype="application/pdf",
    )
