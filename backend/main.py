# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: main.py
#  Purpose: Flask application entry point
#           Run this to start the Crucible API server
#
#  Usage: python3 main.py
#  API runs at: http://localhost:5000
# ─────────────────────────────────────────────────────────

import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from flask import Flask, jsonify
from flask_cors import CORS

from config        import HOST, PORT, DEBUG, CORS_ORIGINS, validate_config
from database      import init_database
from routes        import findings_bp, analyse_bp, reports_bp


def create_app():
    """
    Creates and configures the Flask application.
    Called once on startup.
    """
    app = Flask(__name__)

    # ── Enable CORS ───────────────────────────────────────
    # Allows React frontend to call this API
    CORS(app, origins=CORS_ORIGINS)

    # ── Register all route blueprints ─────────────────────
    app.register_blueprint(findings_bp)
    app.register_blueprint(analyse_bp)
    app.register_blueprint(reports_bp)

    # ── Health check endpoint ─────────────────────────────
    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({
            "status":  "running",
            "tool":    "Crucible",
            "tagline": "Where raw findings are forged into detections",
            "version": "1.0.0",
        })

    # ── Root endpoint ─────────────────────────────────────
    @app.route("/", methods=["GET"])
    def root():
        return jsonify({
            "message": "Crucible API is running",
            "docs":    "Available endpoints below",
            "endpoints": {
                "health":          "GET  /api/health",
                "findings":        "GET  /api/findings",
                "finding_stats":   "GET  /api/findings/stats",
                "sessions":        "GET  /api/sessions",
                "analyse_nmap":    "POST /api/analyse/nmap",
                "analyse_burp":    "POST /api/analyse/burp",
                "analyse_manual":  "POST /api/analyse/manual",
                "killchain":       "POST /api/analyse/killchain",
                "reports":         "GET  /api/reports",
                "generate_report": "POST /api/reports/generate",
            }
        })

    # ── 404 handler ───────────────────────────────────────
    @app.errorhandler(404)
    def not_found(e):
        return jsonify({
            "success": False,
            "error":   "Endpoint not found",
        }), 404

    # ── 500 handler ───────────────────────────────────────
    @app.errorhandler(500)
    def server_error(e):
        return jsonify({
            "success": False,
            "error":   "Internal server error",
        }), 500

    return app


if __name__ == "__main__":
    print("\n" + "═" * 55)
    print("  ⚒  Crucible")
    print("     Where raw findings are forged into detections")
    print("═" * 55)

    # Validate configuration
    config_ok = validate_config()
    if not config_ok:
        print("\n  WARNING: Some config values missing")
        print("  Check your .env file\n")

    # Initialise database
    print("\n[Crucible] Initialising database...")
    init_database()

    # Start server
    print(f"\n[Crucible] Starting API server...")
    print(f"[Crucible] URL: http://localhost:{PORT}")
    print(f"[Crucible] Press Ctrl+C to stop\n")
    print("═" * 55 + "\n")

    app = create_app()
    app.run(
        host=HOST,
        port=PORT,
        debug=DEBUG,
    )
