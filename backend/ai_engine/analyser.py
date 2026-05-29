# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: ai_engine/analyser.py
#  Purpose: AI analysis using Gemini (free) or Claude
# ─────────────────────────────────────────────────────────

import json
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from config import (
    ANTHROPIC_API_KEY,
    GEMINI_API_KEY,
    AI_PROVIDER,
    LLM_MODEL,
    LLM_MAX_TOKENS,
    GEMINI_MODEL
)

# ── Load the right AI client based on config ─────────────
if AI_PROVIDER == "gemini":
    from google import genai
    from google.genai import types
    gemini_client = genai.Client(api_key=GEMINI_API_KEY)
    print("[Crucible][AI] Using Google Gemini (free)")
else:
    import anthropic
    claude_client = anthropic.Anthropic(api_key=ANTHROPIC_API_KEY)
    print("[Crucible][AI] Using Anthropic Claude")


# ── System prompt sent to AI ──────────────────────────────
# This tells the AI exactly what we want back
# It must return ONLY valid JSON — nothing else
SYSTEM_PROMPT = """
You are a senior cybersecurity analyst working inside a tool called Crucible.
Where raw findings are forged into detections.

Your job is to analyse a raw penetration testing finding and return a
structured JSON analysis. You must ONLY respond with valid JSON.
No explanation, no markdown, no code blocks — just raw JSON.

Return this exact JSON structure:

{
  "vulnerability_type": "short name of the vulnerability",
  "affected_service": "service or component affected",
  "attack_vector": "how an attacker would exploit this",
  "severity": "Critical | High | Medium | Low | Informational",
  "cvss_score": 0.0,
  "mitre_technique_id": "T1xxx or T1xxx.xxx",
  "mitre_technique_name": "name of the ATT&CK technique",
  "mitre_tactic": "the ATT&CK tactic e.g. Initial Access",
  "exploit_steps": [
    "step 1 description",
    "step 2 description",
    "step 3 description"
  ],
  "indicators_of_compromise": [
    "IOC 1 — what to look for in logs",
    "IOC 2 — what to look for in logs"
  ],
  "remediation": "clear fix recommendation for developers or admins",
  "confidence": "High | Medium | Low"
}

Strict rules:
- severity must be exactly one of: Critical, High, Medium, Low, Informational
- mitre_technique_id must follow ATT&CK format e.g. T1190 or T1059.001
- cvss_score must be a number between 0.0 and 10.0
- exploit_steps must have at least 2 steps
- indicators_of_compromise must have at least 1 entry
- confidence reflects how certain you are about the MITRE mapping
- NEVER return anything except valid JSON — no extra text at all
"""


def analyse_finding(finding):
    """
    Sends a single finding to the AI and returns
    a structured analysis dictionary.

    Args:
        finding (dict): A finding dict from nmap/burp/manual parser

    Returns:
        dict: Original finding merged with AI analysis
    """
    # Build the message we send to the AI
    user_message = _build_user_message(finding)

    desc_preview = finding.get("description", "")[:60]
    print(f"[Crucible][AI] Analysing: {desc_preview}...")

    # Call the right AI based on config
    if AI_PROVIDER == "gemini":
        return _analyse_with_gemini(finding, user_message)
    else:
        return _analyse_with_claude(finding, user_message)


def analyse_multiple(findings):
    """
    Analyses a list of findings one by one.

    Args:
        findings (list): List of finding dicts from parsers

    Returns:
        list: List of enriched finding dicts
    """
    if not findings:
        print("[Crucible][AI] No findings to analyse")
        return []

    total = len(findings)
    print(f"\n[Crucible][AI] Starting forge — {total} finding(s) to analyse")
    print("[Crucible][AI] " + "─" * 45)

    enriched = []
    for i, finding in enumerate(findings, 1):
        print(f"[Crucible][AI] [{i}/{total}] ", end="")
        result = analyse_finding(finding)
        enriched.append(result)

    success = sum(1 for f in enriched if not f.get("ai_error"))
    print("[Crucible][AI] " + "─" * 45)
    print(f"[Crucible][AI] Forge complete — "
          f"{success}/{total} analysed successfully\n")

    return enriched


# ── Private functions ─────────────────────────────────────

def _analyse_with_gemini(finding, user_message):
    """
    Calls Google Gemini API using new google-genai package.
    """
    try:
        from google.genai import types

        # Combine system prompt and user message
        full_prompt = f"{SYSTEM_PROMPT}\n\n{user_message}"

        response = gemini_client.models.generate_content(
            model=GEMINI_MODEL,
            contents=full_prompt,
            config=types.GenerateContentConfig(
                temperature=0.2,       # lower = more consistent JSON
                max_output_tokens=2000,
            )
        )

        raw_text = response.text.strip()

        # Parse the JSON response
        analysis = _parse_json_response(raw_text)

        if analysis is None:
            print(f"[Crucible][AI] WARNING: Could not parse response")
            finding["ai_analysis"] = None
            finding["ai_error"]    = "JSON parse failed"
            return finding

        enriched  = _merge_finding(finding, analysis)
        technique = analysis.get("mitre_technique_id", "?")
        severity  = analysis.get("severity", "?")
        print(f"[Crucible][AI] ✔ Analysed → "
              f"{technique} | {severity} severity")

        return enriched

    except Exception as e:
        print(f"[Crucible][AI] Gemini ERROR: {e}")
        finding["ai_analysis"] = None
        finding["ai_error"]    = str(e)
        return finding


def _analyse_with_claude(finding, user_message):
    """
    Calls Anthropic Claude API and returns enriched finding.
    Claude supports a separate system prompt parameter.
    """
    try:
        response = claude_client.messages.create(
            model=LLM_MODEL,
            max_tokens=LLM_MAX_TOKENS,
            system=SYSTEM_PROMPT,
            messages=[
                {"role": "user", "content": user_message}
            ]
        )

        raw_text = response.content[0].text.strip()
        analysis = _parse_json_response(raw_text)

        if analysis is None:
            print(f"[Crucible][AI] WARNING: Could not parse response")
            finding["ai_analysis"] = None
            finding["ai_error"]    = "JSON parse failed"
            return finding

        enriched  = _merge_finding(finding, analysis)
        technique = analysis.get("mitre_technique_id", "?")
        severity  = analysis.get("severity", "?")
        print(f"[Crucible][AI] ✔ Analysed → {technique} | {severity} severity")

        return enriched

    except Exception as e:
        print(f"[Crucible][AI] Claude ERROR: {e}")
        finding["ai_analysis"] = None
        finding["ai_error"]    = str(e)
        return finding


def _build_user_message(finding):
    """
    Builds the message we send to the AI from a finding dict.
    More context = better and more accurate AI analysis.
    """
    source  = finding.get("source",       "unknown")
    host    = finding.get("host_ip",      "unknown")
    port    = finding.get("port",         "unknown")
    service = finding.get("service_name", "unknown")
    desc    = finding.get("description",  "no description")

    # Add extra fields depending on where the finding came from
    extra = ""

    if source == "nmap":
        product = finding.get("service_product", "unknown")
        version = finding.get("service_version", "unknown")
        extra   = f"Product : {product}\nVersion : {version}"

    elif source == "burp":
        vuln     = finding.get("vulnerability_name", "unknown")
        endpoint = finding.get("endpoint",           "unknown")
        conf     = finding.get("confidence",         "unknown")
        extra    = (
            f"Vulnerability Name : {vuln}\n"
            f"Endpoint           : {endpoint}\n"
            f"Burp Confidence    : {conf}"
        )

    elif source == "manual":
        extra = "Note: This is a manually entered finding by the analyst"

    message = f"""
Analyse this penetration testing finding from Crucible:

Source  : {source}
Host IP : {host}
Port    : {port}
Service : {service}
{extra}

Finding Description:
{desc}

Return your analysis as JSON only. No other text.
"""
    return message.strip()


def _parse_json_response(raw_text):
    """
    Safely parses JSON from the AI response.
    Handles cases where the AI wraps it in markdown code blocks
    even though we told it not to.
    """
    text = raw_text

    # Remove markdown code block markers if present
    # e.g. ```json ... ``` or ``` ... ```
    if "```" in text:
        lines = text.split("\n")
        lines = [
            line for line in lines
            if not line.strip().startswith("```")
        ]
        text = "\n".join(lines)

    text = text.strip()

    # Try to find JSON object if there is extra text around it
    start = text.find("{")
    end   = text.rfind("}") + 1

    if start != -1 and end > start:
        text = text[start:end]

    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        print(f"[Crucible][AI] JSON decode error: {e}")
        print(f"[Crucible][AI] Raw response preview: {raw_text[:300]}")
        return None


def _merge_finding(finding, analysis):
    """
    Merges the original finding dict with the AI analysis.
    AI values override parser values where they overlap
    because AI analysis is more accurate.
    """
    # Start with a copy of the original finding
    enriched = finding.copy()

    # Override severity with AI assessment (more accurate)
    if analysis.get("severity"):
        enriched["severity"] = analysis["severity"]

    # Add all AI analysis fields to the finding
    enriched["vulnerability_type"]       = analysis.get(
        "vulnerability_type",       "Unknown")
    enriched["affected_service"]         = analysis.get(
        "affected_service",         "Unknown")
    enriched["attack_vector"]            = analysis.get(
        "attack_vector",            "Unknown")
    enriched["cvss_score"]              = analysis.get(
        "cvss_score",               0.0)
    enriched["mitre_technique_id"]       = analysis.get(
        "mitre_technique_id",       "")
    enriched["mitre_technique_name"]     = analysis.get(
        "mitre_technique_name",     "")
    enriched["mitre_tactic"]            = analysis.get(
        "mitre_tactic",             "")
    enriched["exploit_steps"]           = analysis.get(
        "exploit_steps",            [])
    enriched["indicators_of_compromise"] = analysis.get(
        "indicators_of_compromise", [])
    enriched["remediation"]             = analysis.get(
        "remediation",              "")
    enriched["ai_confidence"]           = analysis.get(
        "confidence",               "Low")
    enriched["ai_analysis"]             = analysis
    enriched["ai_error"]                = None

    return enriched
