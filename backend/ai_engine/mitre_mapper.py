# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: ai_engine/mitre_mapper.py
#  Purpose: Validate and enrich MITRE ATT&CK technique IDs
#           returned by the AI analyser
# ─────────────────────────────────────────────────────────

import requests
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


# ── Offline ATT&CK reference table ───────────────────────
# Used when the API is unavailable or for instant validation
# Key = technique ID, Value = (name, tactic, description)
ATTACK_REFERENCE = {
    "T1190": (
        "Exploit Public-Facing Application",
        "Initial Access",
        "Attacker exploits weakness in internet-facing software"
    ),
    "T1059": (
        "Command and Scripting Interpreter",
        "Execution",
        "Attacker uses scripts or command line to execute code"
    ),
    "T1059.001": (
        "PowerShell",
        "Execution",
        "Attacker uses PowerShell for execution"
    ),
    "T1059.004": (
        "Unix Shell",
        "Execution",
        "Attacker uses Unix shell commands for execution"
    ),
    "T1059.007": (
        "JavaScript",
        "Execution",
        "Attacker uses JavaScript for execution (e.g. XSS)"
    ),
    "T1078": (
        "Valid Accounts",
        "Persistence / Privilege Escalation",
        "Attacker uses legitimate credentials to maintain access"
    ),
    "T1021": (
        "Remote Services",
        "Lateral Movement",
        "Attacker uses remote services to move through network"
    ),
    "T1021.001": (
        "Remote Desktop Protocol",
        "Lateral Movement",
        "Attacker uses RDP for lateral movement"
    ),
    "T1021.004": (
        "SSH",
        "Lateral Movement",
        "Attacker uses SSH for lateral movement"
    ),
    "T1040": (
        "Network Sniffing",
        "Credential Access",
        "Attacker captures network traffic to steal credentials"
    ),
    "T1557": (
        "Adversary-in-the-Middle",
        "Credential Access",
        "Attacker intercepts network communications"
    ),
    "T1557.001": (
        "LLMNR/NBT-NS Poisoning",
        "Credential Access",
        "Attacker responds to LLMNR/NBT-NS queries to steal hashes"
    ),
    "T1083": (
        "File and Directory Discovery",
        "Discovery",
        "Attacker enumerates files and directories"
    ),
    "T1110": (
        "Brute Force",
        "Credential Access",
        "Attacker brute forces credentials"
    ),
    "T1110.001": (
        "Password Guessing",
        "Credential Access",
        "Attacker guesses common passwords"
    ),
    "T1133": (
        "External Remote Services",
        "Initial Access",
        "Attacker uses external remote services for access"
    ),
    "T1505": (
        "Server Software Component",
        "Persistence",
        "Attacker installs malicious server components"
    ),
    "T1505.003": (
        "Web Shell",
        "Persistence",
        "Attacker installs a web shell for persistent access"
    ),
    "T1071": (
        "Application Layer Protocol",
        "Command and Control",
        "Attacker uses standard protocols for C2 communication"
    ),
    "T1573": (
        "Encrypted Channel",
        "Command and Control",
        "Attacker uses encrypted channels for C2"
    ),
    "T1090": (
        "Proxy",
        "Command and Control",
        "Attacker uses proxies to route malicious traffic"
    ),
    "T1566": (
        "Phishing",
        "Initial Access",
        "Attacker uses phishing to gain initial access"
    ),
    "T1210": (
        "Exploitation of Remote Services",
        "Lateral Movement",
        "Attacker exploits vulnerabilities in remote services"
    ),
    "T1203": (
        "Exploitation for Client Execution",
        "Execution",
        "Attacker exploits client application vulnerabilities"
    ),
}


def validate_technique(technique_id):
    """
    Validates a MITRE ATT&CK technique ID.
    Checks against our offline reference table first,
    then tries the live MITRE API as a fallback.

    Args:
        technique_id (str): e.g. 'T1190' or 'T1059.001'

    Returns:
        dict: Validation result with technique details
    """
    if not technique_id:
        return _unknown_technique("No technique ID provided")

    # Clean up the ID
    tid = technique_id.strip().upper()

    # ── Check offline reference first (instant) ───────────
    if tid in ATTACK_REFERENCE:
        name, tactic, description = ATTACK_REFERENCE[tid]
        return {
            "valid":        True,
            "technique_id": tid,
            "name":         name,
            "tactic":       tactic,
            "description":  description,
            "source":       "offline_reference",
            "url":          f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"
        }

    # ── Try live MITRE API ────────────────────────────────
    live_result = _fetch_from_mitre_api(tid)
    if live_result:
        return live_result

    # ── Technique not found ───────────────────────────────
    print(f"[Crucible][MITRE] WARNING: Technique {tid} not found — flagging for review")
    return _unknown_technique(f"Technique {tid} not in ATT&CK database")


def enrich_finding(finding):
    """
    Takes an AI-analysed finding and validates/enriches
    its MITRE ATT&CK technique mapping.

    Args:
        finding (dict): AI-enriched finding dict

    Returns:
        dict: Finding with validated MITRE data
    """
    technique_id = finding.get("mitre_technique_id", "")

    if not technique_id:
        print(f"[Crucible][MITRE] No technique ID in finding — skipping validation")
        finding["mitre_valid"]   = False
        finding["mitre_url"]     = ""
        finding["needs_review"]  = True
        return finding

    # Validate the technique
    result = validate_technique(technique_id)

    # Update finding with validated data
    finding["mitre_valid"]          = result["valid"]
    finding["mitre_technique_id"]   = result["technique_id"]
    finding["mitre_technique_name"] = result.get("name", finding.get("mitre_technique_name", ""))
    finding["mitre_tactic"]         = result.get("tactic", finding.get("mitre_tactic", ""))
    finding["mitre_description"]    = result.get("description", "")
    finding["mitre_url"]            = result.get("url", "")
    finding["mitre_source"]         = result.get("source", "")
    finding["needs_review"]         = not result["valid"]

    if result["valid"]:
        print(f"[Crucible][MITRE] ✔ Validated → {result['technique_id']} "
              f"| {result['name']} | {result['tactic']}")
    else:
        print(f"[Crucible][MITRE] ⚠ Invalid technique → flagged for analyst review")

    return finding


def enrich_multiple(findings):
    """
    Validates MITRE techniques for a list of findings.

    Args:
        findings (list): List of AI-analysed finding dicts

    Returns:
        list: List of fully enriched finding dicts
    """
    print(f"\n[Crucible][MITRE] Validating {len(findings)} technique(s)...")

    enriched = []
    for finding in findings:
        result = enrich_finding(finding)
        enriched.append(result)

    valid_count  = sum(1 for f in enriched if f.get("mitre_valid"))
    review_count = sum(1 for f in enriched if f.get("needs_review"))

    print(f"[Crucible][MITRE] Validation complete — "
          f"{valid_count} valid, {review_count} need review\n")

    return enriched


def _fetch_from_mitre_api(technique_id):
    """
    Tries to fetch technique details from the live MITRE API.
    Returns None if unavailable or technique not found.
    """
    try:
        # MITRE ATT&CK TAXII API endpoint
        url = (
            "https://raw.githubusercontent.com/mitre/cti/master/"
            "enterprise-attack/enterprise-attack.json"
        )

        # We don't want to download the whole file
        # Just check if the technique exists via their website
        check_url = (
            f"https://attack.mitre.org/techniques/"
            f"{technique_id.replace('.', '/')}/"
        )

        response = requests.get(check_url, timeout=5)

        if response.status_code == 200:
            return {
                "valid":        True,
                "technique_id": technique_id,
                "name":         technique_id,   # Name not in page easily
                "tactic":       "See ATT&CK",
                "description":  "Verified via live MITRE ATT&CK",
                "source":       "live_api",
                "url":          check_url
            }
        else:
            return None

    except requests.RequestException:
        # No internet or API down — that's fine, use offline reference
        return None


def _unknown_technique(reason):
    """Returns a standard 'not found' result."""
    return {
        "valid":        False,
        "technique_id": "UNKNOWN",
        "name":         "Unknown technique",
        "tactic":       "Unknown",
        "description":  reason,
        "source":       "none",
        "url":          ""
    }


def get_technique_info(technique_id):
    """
    Simple helper — returns technique info from offline reference.
    Used by other modules like sigma_generator.

    Args:
        technique_id (str): e.g. 'T1190'

    Returns:
        tuple: (name, tactic) or ('Unknown', 'Unknown')
    """
    tid = technique_id.strip().upper() if technique_id else ""
    if tid in ATTACK_REFERENCE:
        name, tactic, _ = ATTACK_REFERENCE[tid]
        return name, tactic
    return "Unknown", "Unknown"
