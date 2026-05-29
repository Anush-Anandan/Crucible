# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: ai_engine/sigma_generator.py
#  Purpose: Generate SIGMA detection rules using Gemini/Claude
# ─────────────────────────────────────────────────────────

import uuid
import sys
import os
from datetime import date

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import (
    AI_PROVIDER,
    GEMINI_API_KEY,
    GEMINI_MODEL,
    ANTHROPIC_API_KEY,
    LLM_MODEL,
    LLM_MAX_TOKENS
)

# ── Load the right AI client ──────────────────────────────
if AI_PROVIDER == "gemini":
    from google import genai
    gemini_client = genai.Client(api_key=GEMINI_API_KEY)
    print("[Crucible][SIGMA] Using Google Gemini")
else:
    import anthropic
    claude_client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
    print("[Crucible][SIGMA] Using Anthropic Claude")


# ── System prompt for SIGMA generation ───────────────────
SIGMA_SYSTEM_PROMPT = """
You are a detection engineer working inside a tool called Crucible.
Your job is to write SIGMA detection rules for security findings.

Return ONLY valid SIGMA rule YAML — nothing else.
No explanation, no markdown code blocks, no extra text.

A SIGMA rule must follow this exact structure:

title: <short descriptive title>
id: <uuid>
status: experimental
description: <what this rule detects>
author: Crucible AI
date: <today's date YYYY/MM/DD>
logsource:
    category: <webserver | network_connection | process_creation | authentication>
    product: <apache | nginx | windows | linux>
detection:
    selection:
        <field>|<modifier>:
            - <value1>
            - <value2>
    condition: selection
falsepositives:
    - <realistic false positive scenario>
level: <critical | high | medium | low | informational>
tags:
    - attack.<tactic_lowercase>
    - attack.<technique_id_lowercase>

Rules:
- Use realistic log field names
- Always include at least 2 detection values
- Always include falsepositives
- ONLY return YAML — no other text at all
"""


def generate_sigma_rule(finding):
    """
    Generates a SIGMA detection rule for a single finding.

    Args:
        finding (dict): A fully enriched finding dict

    Returns:
        dict: Finding with sigma_rule field added
    """
    vuln = finding.get("vulnerability_type", "unknown")
    print(f"[Crucible][SIGMA] Generating rule for: {vuln[:50]}...")

    prompt = _build_sigma_prompt(finding)

    try:
        # ── Call the right AI ─────────────────────────────
        if AI_PROVIDER == "gemini":
            raw_yaml = _call_gemini(prompt)
        else:
            raw_yaml = _call_claude(prompt)

        # Clean up any accidental markdown
        raw_yaml = _clean_yaml(raw_yaml)

        # Validate the rule has required fields
        if _validate_sigma(raw_yaml):
            finding["sigma_rule"]  = raw_yaml
            finding["sigma_valid"] = True
            finding["sigma_error"] = None
            print(f"[Crucible][SIGMA] ✔ Rule generated successfully")
        else:
            finding["sigma_rule"]  = raw_yaml
            finding["sigma_valid"] = False
            finding["sigma_error"] = "Missing required fields — analyst review needed"
            print(f"[Crucible][SIGMA] ⚠ Rule needs review")

    except Exception as e:
        print(f"[Crucible][SIGMA] ERROR: {e}")
        finding["sigma_rule"]  = _generate_fallback_rule(finding)
        finding["sigma_valid"] = False
        finding["sigma_error"] = str(e)

    return finding


def generate_sigma_multiple(findings):
    """
    Generates SIGMA rules for a list of findings.

    Args:
        findings (list): List of enriched finding dicts

    Returns:
        list: Findings with sigma_rule added to each
    """
    print(f"\n[Crucible][SIGMA] Generating "
          f"{len(findings)} detection rule(s)...")
    print("[Crucible][SIGMA] " + "─" * 45)

    results = []
    for i, finding in enumerate(findings, 1):
        print(f"[Crucible][SIGMA] [{i}/{len(findings)}] ", end="")
        result = generate_sigma_rule(finding)
        results.append(result)

    valid = sum(1 for f in results if f.get("sigma_valid"))
    print("[Crucible][SIGMA] " + "─" * 45)
    print(f"[Crucible][SIGMA] Complete — "
          f"{valid}/{len(results)} valid rules\n")

    return results


def _call_gemini(prompt):
    """Sends prompt to Google Gemini using new package."""
    from google.genai import types

    full_prompt = f"{SIGMA_SYSTEM_PROMPT}\n\n{prompt}"

    response = gemini_client.models.generate_content(
        model=GEMINI_MODEL,
        contents=full_prompt,
        config=types.GenerateContentConfig(
            temperature=0.1,        # very low = consistent YAML output
            max_output_tokens=2000,
        )
    )
    return response.text.strip()


def _call_claude(prompt):
    """Sends prompt to Claude and returns response text."""
    response = claude_client.messages.create(
        model=LLM_MODEL,
        max_tokens=LLM_MAX_TOKENS,
        system=SIGMA_SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}]
    )
    return response.content[0].text.strip()


def _build_sigma_prompt(finding):
    """Builds the user message for SIGMA generation."""
    vuln_type = finding.get("vulnerability_type",      "Unknown")
    service   = finding.get("affected_service",         "Unknown")
    vector    = finding.get("attack_vector",            "Unknown")
    severity  = finding.get("severity",                 "Medium")
    technique = finding.get("mitre_technique_id",       "")
    tactic    = finding.get("mitre_tactic",             "")
    iocs      = finding.get("indicators_of_compromise", [])
    desc      = finding.get("description",              "")
    today     = date.today().strftime("%Y/%m/%d")

    ioc_list  = "\n".join(
        f"- {ioc}" for ioc in iocs
    ) if iocs else "- No IOCs provided"

    prompt = f"""
Generate a SIGMA detection rule for this Crucible finding:

Vulnerability Type : {vuln_type}
Affected Service   : {service}
Attack Vector      : {vector}
Severity           : {severity}
MITRE Technique    : {technique}
MITRE Tactic       : {tactic}
Today's Date       : {today}

Finding Description:
{desc}

Indicators of Compromise to detect:
{ioc_list}

Write a SIGMA rule that detects this in a SIEM.
Return ONLY the YAML — nothing else.
"""
    return prompt.strip()


def _clean_yaml(raw_text):
    """
    Removes markdown code block markers if AI included them.
    e.g. ```yaml ... ``` becomes just the YAML
    """
    text = raw_text.strip()

    if text.startswith("```"):
        lines = text.split("\n")
        lines = [l for l in lines
                 if not l.strip().startswith("```")]
        text  = "\n".join(lines)

    return text.strip()


def _validate_sigma(yaml_text):
    """
    Checks that the SIGMA rule has all required fields.
    """
    required = [
        "title:",
        "status:",
        "logsource:",
        "detection:",
        "condition:",
        "level:",
    ]

    for field in required:
        if field not in yaml_text:
            print(f"[Crucible][SIGMA] Missing field: {field}")
            return False

    return True


def _generate_fallback_rule(finding):
    """
    Generates a basic fallback SIGMA rule when AI call fails.
    Ensures every finding always gets some detection rule.
    """
    vuln_type = finding.get("vulnerability_type", "Unknown")
    severity  = finding.get("severity", "medium").lower()
    technique = finding.get("mitre_technique_id", "T0000")
    tactic    = finding.get(
        "mitre_tactic", "unknown"
    ).lower().replace(" ", "_")
    today     = date.today().strftime("%Y/%m/%d")
    rule_id   = str(uuid.uuid4())

    return f"""title: {vuln_type} detected
id: {rule_id}
status: experimental
description: >
    Auto-generated fallback rule for {vuln_type}.
    This rule requires manual analyst review and tuning.
author: Crucible AI (fallback)
date: {today}
logsource:
    category: network_connection
detection:
    selection:
        dst_port|contains:
            - '80'
            - '443'
    condition: selection
falsepositives:
    - Legitimate traffic
    - Requires manual tuning for your environment
level: {severity}
tags:
    - attack.{tactic}
    - attack.{technique.lower()}
"""
