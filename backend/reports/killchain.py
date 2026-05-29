# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: reports/killchain.py
#  Purpose: Chain multiple findings into a realistic
#           attack narrative using AI
# ─────────────────────────────────────────────────────────

import json
import sys
import os
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import (
    AI_PROVIDER,
    GEMINI_API_KEY,
    GEMINI_MODEL,
    ANTHROPIC_API_KEY,
    LLM_MODEL,
    LLM_MAX_TOKENS,
)

# ── Load the right AI client ──────────────────────────────
if AI_PROVIDER == "gemini":
    from google import genai
    from google.genai import types
    gemini_client = genai.Client(api_key=GEMINI_API_KEY)
else:
    import anthropic
    claude_client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)


# ── ATT&CK tactic order ───────────────────────────────────
# This defines the realistic order an attacker follows
# Used to sort findings into the correct kill chain sequence
TACTIC_ORDER = {
    "reconnaissance":        1,
    "resource development":  2,
    "initial access":        3,
    "execution":             4,
    "persistence":           5,
    "privilege escalation":  6,
    "defense evasion":       7,
    "credential access":     8,
    "discovery":             9,
    "lateral movement":      10,
    "collection":            11,
    "command and control":   12,
    "exfiltration":          13,
    "impact":                14,
}

# ── System prompt ─────────────────────────────────────────
KILLCHAIN_SYSTEM_PROMPT = """
You are a senior threat intelligence analyst working inside
a tool called Crucible — Where raw findings are forged into detections.

You will receive a list of penetration testing findings.
Your job is to construct a realistic attack kill chain narrative
that shows how a real attacker would chain these vulnerabilities
together to compromise the target system.

Return ONLY valid JSON — no markdown, no explanation, no extra text.

Return this exact structure:

{
  "title": "short attack scenario title",
  "target_summary": "one sentence describing the target environment",
  "total_phases": 0,
  "estimated_time_to_compromise": "e.g. 2-4 hours",
  "overall_risk": "Critical | High | Medium | Low",
  "attack_summary": "2-3 sentence overview of the full attack",
  "phases": [
    {
      "phase_number": 1,
      "phase_name": "e.g. Initial Access",
      "tactic": "MITRE tactic name",
      "technique_id": "T1xxx",
      "technique_name": "MITRE technique name",
      "finding_used": "which vulnerability the attacker exploits",
      "attacker_action": "what the attacker does in this phase",
      "attacker_goal": "what the attacker is trying to achieve",
      "evidence_in_logs": "what a defender would see in logs",
      "detection_opportunity": "best chance to detect this phase"
    }
  ],
  "pivot_points": [
    "key moment 1 where attacker gains significant advantage",
    "key moment 2 where attacker gains significant advantage"
  ],
  "defender_recommendations": [
    "most impactful defensive action 1",
    "most impactful defensive action 2",
    "most impactful defensive action 3"
  ],
  "earliest_detection_phase": 1,
  "earliest_detection_reason": "why this phase is the best detection opportunity"
}

Rules:
- phases must be in realistic attacker sequence order
- each phase must use at least one of the provided findings
- attacker_action must be specific and technical
- evidence_in_logs must reference real log sources
- overall_risk must reflect the worst-case scenario
- NEVER return anything except valid JSON
"""


def build_kill_chain(findings):
    """
    Takes a list of enriched findings and builds a
    complete kill chain narrative using AI.

    Args:
        findings (list): List of enriched finding dicts
                         from the AI engine + MITRE mapper

    Returns:
        dict: Complete kill chain with phases and narrative
    """
    if not findings:
        print("[Crucible][KillChain] No findings provided")
        return _empty_killchain()

    if len(findings) == 1:
        print("[Crucible][KillChain] Only 1 finding — "
              "building single-phase chain")

    print(f"\n[Crucible][KillChain] Building kill chain "
          f"from {len(findings)} finding(s)...")

    # Sort findings by tactic order before sending to AI
    sorted_findings = _sort_by_tactic(findings)

    # Build the prompt
    prompt = _build_prompt(sorted_findings)

    # Call AI
    if AI_PROVIDER == "gemini":
        result = _call_gemini(prompt)
    else:
        result = _call_claude(prompt)

    if result is None:
        print("[Crucible][KillChain] AI call failed — "
              "using structured fallback")
        result = _build_fallback_chain(sorted_findings)

    # Add metadata
    result["generated_at"]    = datetime.now().isoformat()
    result["finding_count"]   = len(findings)
    result["findings_used"]   = [
        {
            "vulnerability_type": f.get("vulnerability_type", "Unknown"),
            "severity":           f.get("severity", "Unknown"),
            "mitre_technique_id": f.get("mitre_technique_id", ""),
            "host_ip":            f.get("host_ip", "unknown"),
        }
        for f in findings
    ]

    phases = result.get("phases", [])
    print(f"[Crucible][KillChain] ✔ Kill chain built — "
          f"{len(phases)} phase(s)")
    print(f"[Crucible][KillChain] ✔ Overall risk: "
          f"{result.get('overall_risk', 'Unknown')}")
    print(f"[Crucible][KillChain] ✔ Est. time to compromise: "
          f"{result.get('estimated_time_to_compromise', 'Unknown')}")

    return result


def _sort_by_tactic(findings):
    """
    Sorts findings by MITRE tactic order.
    This ensures the kill chain flows in realistic
    attacker sequence (Initial Access → Execution →
    Persistence → etc.)
    """
    def tactic_key(finding):
        tactic = finding.get("mitre_tactic", "").lower()
        # Default to middle of chain if tactic unknown
        return TACTIC_ORDER.get(tactic, 7)

    return sorted(findings, key=tactic_key)


def _build_prompt(findings):
    """
    Builds the AI prompt from the list of findings.
    Gives the AI full context about each finding.
    """
    # Build a structured summary of each finding
    findings_text = ""
    for i, f in enumerate(findings, 1):
        findings_text += f"""
Finding {i}:
  Vulnerability  : {f.get('vulnerability_type', 'Unknown')}
  Host           : {f.get('host_ip', 'unknown')}
  Port/Service   : {f.get('port', '?')} / {f.get('service_name', '?')}
  Severity       : {f.get('severity', 'Unknown')}
  CVSS Score     : {f.get('cvss_score', 0.0)}
  MITRE Technique: {f.get('mitre_technique_id', '')} — {f.get('mitre_technique_name', '')}
  MITRE Tactic   : {f.get('mitre_tactic', '')}
  Attack Vector  : {f.get('attack_vector', '')}
  Description    : {f.get('description', '')[:200]}
  Exploit Steps  : {'; '.join(f.get('exploit_steps', [])[:2])}
"""

    prompt = f"""
Build a realistic attack kill chain narrative for these
penetration testing findings from Crucible:

{findings_text}

Chain these findings into a realistic attack scenario showing
how an attacker would exploit them in sequence to compromise
the target. Return JSON only.
"""
    return prompt.strip()


def _call_gemini(prompt):
    """Calls Gemini API for kill chain generation."""
    try:
        full_prompt = f"{KILLCHAIN_SYSTEM_PROMPT}\n\n{prompt}"

        response = gemini_client.models.generate_content(
            model=GEMINI_MODEL,
            contents=full_prompt,
            config=types.GenerateContentConfig(
                temperature=0.3,
                max_output_tokens=3000,
            )
        )

        raw_text = response.text.strip()
        return _parse_json(raw_text)

    except Exception as e:
        print(f"[Crucible][KillChain] Gemini ERROR: {e}")
        return None


def _call_claude(prompt):
    """Calls Claude API for kill chain generation."""
    try:
        response = claude_client.messages.create(
            model=LLM_MODEL,
            max_tokens=3000,
            system=KILLCHAIN_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": prompt}]
        )
        raw_text = response.content[0].text.strip()
        return _parse_json(raw_text)

    except Exception as e:
        print(f"[Crucible][KillChain] Claude ERROR: {e}")
        return None


def _parse_json(raw_text):
    """Safely parses JSON from AI response."""
    text = raw_text

    # Remove markdown code blocks if present
    if "```" in text:
        lines = text.split("\n")
        lines = [l for l in lines
                 if not l.strip().startswith("```")]
        text = "\n".join(lines)

    # Extract JSON object
    start = text.find("{")
    end   = text.rfind("}") + 1

    if start != -1 and end > start:
        text = text[start:end]

    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        print(f"[Crucible][KillChain] JSON parse error: {e}")
        return None


def _build_fallback_chain(findings):
    """
    Builds a structured kill chain without AI.
    Used when AI call fails — ensures tool always
    produces output.
    """
    phases = []

    for i, finding in enumerate(findings, 1):
        tactic    = finding.get("mitre_tactic",        "Unknown")
        technique = finding.get("mitre_technique_id",  "")
        tech_name = finding.get("mitre_technique_name","Unknown")
        vuln      = finding.get("vulnerability_type",  "Unknown")
        host      = finding.get("host_ip",             "unknown")
        vector    = finding.get("attack_vector",        "")
        steps     = finding.get("exploit_steps",       [])
        iocs      = finding.get("indicators_of_compromise", [])

        phase = {
            "phase_number":         i,
            "phase_name":           tactic,
            "tactic":               tactic,
            "technique_id":         technique,
            "technique_name":       tech_name,
            "finding_used":         vuln,
            "attacker_action":      (
                steps[0] if steps
                else f"Exploit {vuln} on {host}"
            ),
            "attacker_goal":        f"Achieve {tactic.lower()}",
            "evidence_in_logs":     (
                iocs[0] if iocs
                else "Review relevant logs for anomalies"
            ),
            "detection_opportunity": (
                f"Monitor for {tech_name} indicators"
            ),
        }
        phases.append(phase)

    # Get highest severity
    severities   = [f.get("severity", "Low") for f in findings]
    overall_risk = "High"
    if "Critical" in severities:
        overall_risk = "Critical"
    elif "High" in severities:
        overall_risk = "High"
    elif "Medium" in severities:
        overall_risk = "Medium"
    else:
        overall_risk = "Low"

    return {
        "title":           "Attack Chain Analysis",
        "target_summary":  f"Target with {len(findings)} identified vulnerabilities",
        "total_phases":    len(phases),
        "estimated_time_to_compromise": "Unknown — manual review needed",
        "overall_risk":    overall_risk,
        "attack_summary": (
            f"Analysis of {len(findings)} findings across "
            f"{len(set(f.get('host_ip','?') for f in findings))} host(s). "
            "Manual review recommended for complete kill chain."
        ),
        "phases":          phases,
        "pivot_points":    [
            "Initial vulnerability exploitation",
            "Privilege escalation or lateral movement"
        ],
        "defender_recommendations": [
            "Patch identified vulnerabilities immediately",
            "Implement network segmentation",
            "Enable comprehensive logging and monitoring",
        ],
        "earliest_detection_phase":  1,
        "earliest_detection_reason": "Detection at initial access phase limits attacker impact",
    }


def _empty_killchain():
    """Returns an empty kill chain structure."""
    return {
        "title":           "No findings to analyse",
        "target_summary":  "No findings provided",
        "total_phases":    0,
        "estimated_time_to_compromise": "N/A",
        "overall_risk":    "Unknown",
        "attack_summary":  "No findings were provided for analysis",
        "phases":          [],
        "pivot_points":    [],
        "defender_recommendations": [],
        "earliest_detection_phase":  0,
        "earliest_detection_reason": "N/A",
        "generated_at":    datetime.now().isoformat(),
        "finding_count":   0,
        "findings_used":   [],
    }


def format_killchain_text(killchain):
    """
    Formats a kill chain dict into readable text
    for terminal display or report embedding.

    Args:
        killchain (dict): Kill chain dict from build_kill_chain()

    Returns:
        str: Formatted text output
    """
    lines = []
    div   = "─" * 55

    lines.append(f"\n{'═' * 55}")
    lines.append(f"  ⚒  CRUCIBLE KILL CHAIN ANALYSIS")
    lines.append(f"{'═' * 55}")
    lines.append(f"  {killchain.get('title', 'Attack Analysis')}")
    lines.append(f"{'═' * 55}\n")

    lines.append(f"  Target   : {killchain.get('target_summary', '')}")
    lines.append(f"  Risk     : {killchain.get('overall_risk', '')}")
    lines.append(f"  Est. Time: {killchain.get('estimated_time_to_compromise', '')}")
    lines.append(f"  Phases   : {killchain.get('total_phases', 0)}")
    lines.append("")
    lines.append(f"  Summary:")
    lines.append(f"  {killchain.get('attack_summary', '')}")
    lines.append("")

    # Phases
    for phase in killchain.get("phases", []):
        num  = phase.get("phase_number", "?")
        name = phase.get("phase_name",   "Unknown")
        tid  = phase.get("technique_id", "")
        lines.append(f"  {div}")
        lines.append(
            f"  PHASE {num} — {name.upper()} [{tid}]"
        )
        lines.append(f"  {div}")
        lines.append(
            f"  Finding Used  : {phase.get('finding_used', '')}"
        )
        lines.append(
            f"  Action        : {phase.get('attacker_action', '')}"
        )
        lines.append(
            f"  Goal          : {phase.get('attacker_goal', '')}"
        )
        lines.append(
            f"  Log Evidence  : {phase.get('evidence_in_logs', '')}"
        )
        lines.append(
            f"  Detect Here   : {phase.get('detection_opportunity', '')}"
        )
        lines.append("")

    # Pivot points
    pivots = killchain.get("pivot_points", [])
    if pivots:
        lines.append(f"  {div}")
        lines.append("  KEY PIVOT POINTS")
        lines.append(f"  {div}")
        for p in pivots:
            lines.append(f"  → {p}")
        lines.append("")

    # Recommendations
    recs = killchain.get("defender_recommendations", [])
    if recs:
        lines.append(f"  {div}")
        lines.append("  DEFENDER RECOMMENDATIONS")
        lines.append(f"  {div}")
        for r in recs:
            lines.append(f"  ✔ {r}")
        lines.append("")

    # Earliest detection
    lines.append(f"  {div}")
    lines.append("  EARLIEST DETECTION OPPORTUNITY")
    lines.append(f"  {div}")
    lines.append(
        f"  Phase {killchain.get('earliest_detection_phase', '?')}: "
        f"{killchain.get('earliest_detection_reason', '')}"
    )
    lines.append(f"\n{'═' * 55}\n")

    return "\n".join(lines)
