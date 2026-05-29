# ─────────────────────────────────────────────────────────
#  Crucible — reports/__init__.py
# ─────────────────────────────────────────────────────────

from .killchain      import build_kill_chain, format_killchain_text
from .pdf_generator  import (
    generate_redteam_report,
    generate_soc_playbook,
    generate_both_reports,
)
