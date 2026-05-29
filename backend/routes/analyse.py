# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: routes/analyse.py
#  Purpose: API endpoints for running the full
#           Crucible pipeline on uploaded scan files
#
#  Endpoints:
#  POST /api/analyse/nmap    → upload + analyse Nmap XML
#  POST /api/analyse/burp    → upload + analyse Burp XML
#  POST /api/analyse/manual  → submit manual finding text
#  POST /api/analyse/killchain → build kill chain from findings
# ─────────────────────────────────────────────────────────

import os
import sys
import tempfile
from flask import Blueprint, jsonify, request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from parsers.nmap_parser    import parse_nmap
from parsers.burp_parser    import parse_burp
from parsers.manual_parser  import parse_manual
from ai_engine.analyser     import analyse_multiple
from ai_engine.mitre_mapper import enrich_multiple
from ai_engine.sigma_generator import generate_sigma_multiple
from reports.killchain      import build_kill_chain
from database               import (
    create_session,
    update_session_status,
    save_findings,
    get_all_findings,
)

analyse_bp = Blueprint("analyse", __name__)


def _run_full_pipeline(findings, session_name, source):
    """
    Runs the complete Crucible pipeline:
    Parse → AI Analyse → MITRE Map → SIGMA Generate → Save

    Args:
        findings     (list): Raw parsed findings
        session_name (str):  Name for this scan session
        source       (str):  'nmap' | 'burp' | 'manual'

    Returns:
        dict: Result with session_id and enriched findings
    """
    if not findings:
        return {
            "success": False,
            "error":   "No findings extracted from input",
        }

    # Step 1 — Create database session
    session_id = create_session(
        name=session_name,
        source=source,
    )

    try:
        # Step 2 — AI Analysis
        print(f"\n[Crucible][API] Step 1: AI analysis "
              f"({len(findings)} findings)...")
        analysed = analyse_multiple(findings)

        # Step 3 — MITRE ATT&CK Validation
        print(f"[Crucible][API] Step 2: MITRE mapping...")
        enriched = enrich_multiple(analysed)

        # Step 4 — SIGMA Rule Generation
        print(f"[Crucible][API] Step 3: SIGMA generation...")
        final = generate_sigma_multiple(enriched)

        # Step 5 — Save to database
        print(f"[Crucible][API] Step 4: Saving to database...")
        saved_ids = save_findings(final, session_id)

        # Step 6 — Update session status
        update_session_status(
            session_id, "complete", len(saved_ids)
        )

        print(f"[Crucible][API] ✔ Pipeline complete — "
              f"{len(saved_ids)} findings saved")

        return {
            "success":    True,
            "session_id": session_id,
            "count":      len(final),
            "findings":   final,
        }

    except Exception as e:
        update_session_status(session_id, "error")
        print(f"[Crucible][API] Pipeline ERROR: {e}")
        return {
            "success": False,
            "error":   str(e),
        }


@analyse_bp.route("/api/analyse/nmap", methods=["POST"])
def analyse_nmap():
    """
    Accepts a Nmap XML file upload and runs the full pipeline.

    Request: multipart/form-data with file field 'file'
    Response: JSON with session_id and enriched findings
    """
    if "file" not in request.files:
        return jsonify({
            "success": False,
            "error":   "No file provided — send file as 'file' field",
        }), 400

    uploaded_file = request.files["file"]

    if uploaded_file.filename == "":
        return jsonify({
            "success": False,
            "error":   "Empty filename",
        }), 400

    if not uploaded_file.filename.endswith(".xml"):
        return jsonify({
            "success": False,
            "error":   "File must be a .xml file",
        }), 400

    # Save uploaded file temporarily
    tmp = tempfile.NamedTemporaryFile(
        suffix=".xml", delete=False
    )
    uploaded_file.save(tmp.name)
    tmp.close()

    try:
        print(f"\n[Crucible][API] Nmap file received: "
              f"{uploaded_file.filename}")

        # Parse the file
        findings = parse_nmap(tmp.name)

        if not findings:
            return jsonify({
                "success": False,
                "error":   "No open ports found in Nmap scan",
            }), 422

        # Run full pipeline
        result = _run_full_pipeline(
            findings,
            session_name=f"Nmap — {uploaded_file.filename}",
            source="nmap",
        )

        return jsonify(result), 200 if result["success"] else 500

    finally:
        # Always clean up temp file
        os.unlink(tmp.name)


@analyse_bp.route("/api/analyse/burp", methods=["POST"])
def analyse_burp():
    """
    Accepts a Burp Suite XML export and runs the full pipeline.

    Request: multipart/form-data with file field 'file'
    Response: JSON with session_id and enriched findings
    """
    if "file" not in request.files:
        return jsonify({
            "success": False,
            "error":   "No file provided",
        }), 400

    uploaded_file = request.files["file"]

    if not uploaded_file.filename.endswith(".xml"):
        return jsonify({
            "success": False,
            "error":   "File must be a .xml file",
        }), 400

    tmp = tempfile.NamedTemporaryFile(
        suffix=".xml", delete=False
    )
    uploaded_file.save(tmp.name)
    tmp.close()

    try:
        print(f"\n[Crucible][API] Burp file received: "
              f"{uploaded_file.filename}")

        findings = parse_burp(tmp.name)

        if not findings:
            return jsonify({
                "success": False,
                "error":   "No issues found in Burp export",
            }), 422

        result = _run_full_pipeline(
            findings,
            session_name=f"Burp — {uploaded_file.filename}",
            source="burp",
        )

        return jsonify(result), 200 if result["success"] else 500

    finally:
        os.unlink(tmp.name)


@analyse_bp.route("/api/analyse/manual", methods=["POST"])
def analyse_manual():
    """
    Accepts a manual finding description as JSON text
    and runs the full pipeline.

    Request: JSON body { "text": "finding description here" }
    Response: JSON with session_id and enriched finding
    """
    body = request.get_json()

    if not body or "text" not in body:
        return jsonify({
            "success": False,
            "error":   "Send JSON body with 'text' field",
        }), 400

    text = body["text"].strip()

    if len(text) < 10:
        return jsonify({
            "success": False,
            "error":   "Finding description too short (min 10 chars)",
        }), 400

    print(f"\n[Crucible][API] Manual finding received "
          f"({len(text)} chars)")

    finding = parse_manual(text)

    if not finding:
        return jsonify({
            "success": False,
            "error":   "Could not parse manual finding",
        }), 422

    result = _run_full_pipeline(
        [finding],
        session_name=f"Manual — {text[:40]}...",
        source="manual",
    )

    return jsonify(result), 200 if result["success"] else 500


@analyse_bp.route("/api/analyse/killchain", methods=["POST"])
def analyse_killchain():
    """
    Builds a kill chain from findings in a session
    or from a provided list of finding IDs.

    Request: JSON body { "session_id": "xxx" }
          or JSON body { "finding_ids": ["id1", "id2"] }
    Response: JSON with kill chain narrative
    """
    body = request.get_json()

    if not body:
        return jsonify({
            "success": False,
            "error":   "Send JSON body with session_id or finding_ids",
        }), 400

    session_id  = body.get("session_id")
    finding_ids = body.get("finding_ids", [])

    # Get findings from database
    if session_id:
        findings = get_all_findings(session_id)
    elif finding_ids:
        from database import get_finding
        findings = [
            get_finding(fid)
            for fid in finding_ids
            if get_finding(fid)
        ]
    else:
        return jsonify({
            "success": False,
            "error":   "Provide session_id or finding_ids",
        }), 400

    if not findings:
        return jsonify({
            "success": False,
            "error":   "No findings found for kill chain",
        }), 404

    print(f"\n[Crucible][API] Building kill chain "
          f"from {len(findings)} findings...")

    killchain = build_kill_chain(findings)

    return jsonify({
        "success":   True,
        "killchain": killchain,
    })
