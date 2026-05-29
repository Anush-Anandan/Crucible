# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: routes/findings.py
#  Purpose: API endpoints for managing findings
#
#  Endpoints:
#  GET  /api/findings          → get all findings
#  GET  /api/findings/<id>     → get one finding
#  DELETE /api/findings/<id>   → delete a finding
#  GET  /api/findings/stats    → get dashboard statistics
#  GET  /api/sessions          → get all scan sessions
# ─────────────────────────────────────────────────────────

from flask import Blueprint, jsonify, request
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from database import (
    get_all_findings,
    get_finding,
    delete_finding,
    get_statistics,
    get_all_sessions,
    get_session,
    get_findings_by_severity,
)

# Create the blueprint
findings_bp = Blueprint("findings", __name__)


@findings_bp.route("/api/findings", methods=["GET"])
def get_findings():
    """
    Returns all findings.
    Optional query params:
    ?session_id=xxx  → filter by session
    ?severity=High   → filter by severity
    """
    session_id = request.args.get("session_id")
    severity   = request.args.get("severity")

    if severity:
        findings = get_findings_by_severity(severity)
    else:
        findings = get_all_findings(session_id)

    return jsonify({
        "success": True,
        "count":   len(findings),
        "data":    findings,
    })


@findings_bp.route("/api/findings/stats", methods=["GET"])
def get_stats():
    """
    Returns dashboard statistics.
    Total findings, by severity, SIGMA coverage, etc.
    """
    stats = get_statistics()
    return jsonify({
        "success": True,
        "data":    stats,
    })


@findings_bp.route("/api/findings/<finding_id>", methods=["GET"])
def get_one_finding(finding_id):
    """
    Returns a single finding by ID.
    """
    finding = get_finding(finding_id)

    if not finding:
        return jsonify({
            "success": False,
            "error":   f"Finding {finding_id} not found",
        }), 404

    return jsonify({
        "success": True,
        "data":    finding,
    })


@findings_bp.route("/api/findings/<finding_id>", methods=["DELETE"])
def remove_finding(finding_id):
    """
    Deletes a finding by ID.
    """
    deleted = delete_finding(finding_id)

    if not deleted:
        return jsonify({
            "success": False,
            "error":   f"Finding {finding_id} not found",
        }), 404

    return jsonify({
        "success": True,
        "message": f"Finding {finding_id} deleted",
    })


@findings_bp.route("/api/sessions", methods=["GET"])
def get_sessions():
    """
    Returns all scan sessions.
    """
    sessions = get_all_sessions()
    return jsonify({
        "success": True,
        "count":   len(sessions),
        "data":    sessions,
    })


@findings_bp.route("/api/sessions/<session_id>", methods=["GET"])
def get_one_session(session_id):
    """
    Returns a single session with its findings.
    """
    session = get_session(session_id)

    if not session:
        return jsonify({
            "success": False,
            "error":   f"Session {session_id} not found",
        }), 404

    findings = get_all_findings(session_id)

    return jsonify({
        "success":  True,
        "session":  session,
        "findings": findings,
        "count":    len(findings),
    })
