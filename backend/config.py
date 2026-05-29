# backend/config.py
# ─────────────────────────────────────────────────────────
#   ██████╗██████╗ ██╗   ██╗ ██████╗██╗██████╗ ██╗     ███████╗
#  ██╔════╝██╔══██╗██║   ██║██╔════╝██║██╔══██╗██║     ██╔════╝
#  ██║     ██████╔╝██║   ██║██║     ██║██████╔╝██║     █████╗
#  ██║     ██╔══██╗██║   ██║██║     ██║██╔══██╗██║     ██╔══╝
#  ╚██████╗██║  ██║╚██████╔╝╚██████╗██║██████╔╝███████╗███████╗
#   ╚═════╝╚═╝  ╚═╝ ╚═════╝  ╚═════╝╚═╝╚═════╝╚══════╝╚══════╝
#
#  Where raw findings are forged into detections
# ─────────────────────────────────────────────────────────

import os
from dotenv import load_dotenv

# Load .env from project root (one level above backend/)
dotenv_path = os.path.join(os.path.dirname(__file__), "..", ".env")
load_dotenv(dotenv_path=dotenv_path)

# ── App Identity ──────────────────────────────────────────
APP_NAME    = "Crucible"
APP_TAGLINE = "Where raw findings are forged into detections"
APP_VERSION = "1.0.0"

# ── Gemini API (Free) ─────────────────────────────────────
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL   = "models/gemini-2.5-flash"   # free and fast

# ── Anthropic Claude API (Paid - kept as fallback) ────────
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
LLM_MODEL         = "claude-sonnet-4-5"
LLM_MAX_TOKENS    = 2000

# ── AI Provider Selection ─────────────────────────────────
# Automatically picks Gemini if key exists, else Claude
if GEMINI_API_KEY:
    AI_PROVIDER = "gemini"
else:
    AI_PROVIDER = "anthropic"

# ── Ollama (offline fallback) ─────────────────────────────
OLLAMA_MODEL = "mistral"
OLLAMA_URL   = "http://localhost:11434"

# ── Optional Enrichment APIs ──────────────────────────────
# These are optional — Crucible works fine without them
NVD_API_KEY   = os.getenv("NVD_API_KEY",   "")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY", "")

# ── Flask Settings ────────────────────────────────────────
DEBUG = True
PORT  = 5000
HOST  = "0.0.0.0"

# Allow React frontend to talk to Flask backend
CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173"
]

# ── Database ──────────────────────────────────────────────
DB_PATH = os.path.join(
    os.path.dirname(__file__), "data", "crucible.db"
)

# ── Output Folders ────────────────────────────────────────
OUTPUT_DIR = os.path.join(
    os.path.dirname(__file__), "..", "output_reports"
)

# ── Severity Levels ───────────────────────────────────────
SEVERITY_LEVELS = [
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational"
]

# ── Validate on startup ───────────────────────────────────
def validate_config():
    """
    Checks required config values are present.
    Called once when Crucible starts.
    """
    issues = []

    # Check AI provider
    if AI_PROVIDER == "gemini" and not GEMINI_API_KEY:
        issues.append("GEMINI_API_KEY missing — AI features won't work")

    if AI_PROVIDER == "anthropic" and not ANTHROPIC_API_KEY:
        issues.append("ANTHROPIC_API_KEY missing — AI features won't work")

    # Create output folder if missing
    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR, exist_ok=True)

    # Create database folder if missing
    db_dir = os.path.dirname(DB_PATH)
    if not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)

    # Print status
    if issues:
        print(f"\n[Crucible] ⚠ Configuration warnings:")
        for issue in issues:
            print(f"   → {issue}")
    else:
        print(f"\n[Crucible] ✔ Configuration loaded — "
              f"{APP_NAME} v{APP_VERSION}")
        print(f"[Crucible] ✔ AI Provider — {AI_PROVIDER.upper()} "
              f"({GEMINI_MODEL if AI_PROVIDER == 'gemini' else LLM_MODEL})")

    return len(issues) == 0
