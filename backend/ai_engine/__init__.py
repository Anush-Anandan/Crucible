# ─────────────────────────────────────────────────────────
#  Crucible — ai_engine/__init__.py
# ─────────────────────────────────────────────────────────

from .analyser       import analyse_finding, analyse_multiple
from .mitre_mapper   import enrich_finding, enrich_multiple
from .sigma_generator import generate_sigma_rule, generate_sigma_multiple
