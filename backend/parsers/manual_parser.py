# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: parsers/manual_parser.py
#  Purpose: Handle free-text analyst notes as findings
# ─────────────────────────────────────────────────────────


def parse_manual(text):
    """
    Wraps a free-text analyst note into a finding dictionary.
    The AI engine does the heavy lifting of extracting
    structure from the raw description.

    Args:
        text (str): Raw text description typed by the analyst

    Returns:
        dict: A single finding dictionary, or None if empty
    """
    if not text or not text.strip():
        print("[Crucible][Manual] ERROR: Empty finding text provided")
        return None

    finding = {
        "source":       "manual",
        "host_ip":      "unknown",    # AI will extract this
        "hostname":     "unknown",    # AI will extract this
        "port":         "unknown",    # AI will extract this
        "protocol":     "unknown",
        "service_name": "unknown",
        "severity":     "unknown",    # AI will determine this
        "description":  text.strip(), # Full text → goes to AI
        "raw_detail":   text.strip(),
    }

    print(f"[Crucible][Manual] Forged manual finding ({len(text)} chars)")
    return finding
