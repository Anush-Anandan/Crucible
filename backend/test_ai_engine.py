# ─────────────────────────────────────────────────────────
#  Crucible — test_ai_engine.py
#  Tests the full AI pipeline on one sample finding
#  Usage: python3 test_ai_engine.py
# ─────────────────────────────────────────────────────────

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from config          import validate_config, APP_NAME
from ai_engine.analyser        import analyse_finding
from ai_engine.mitre_mapper    import enrich_finding
from ai_engine.sigma_generator import generate_sigma_rule

DIVIDER = "═" * 55


def print_finding(finding):
    """Pretty prints a finding to the terminal."""
    print(f"\n  Vulnerability  : {finding.get('vulnerability_type', '?')}")
    print(f"  Severity       : {finding.get('severity', '?')}")
    print(f"  CVSS Score     : {finding.get('cvss_score', '?')}")
    print(f"  MITRE ID       : {finding.get('mitre_technique_id', '?')}")
    print(f"  MITRE Name     : {finding.get('mitre_technique_name', '?')}")
    print(f"  Tactic         : {finding.get('mitre_tactic', '?')}")
    print(f"  MITRE Valid    : {finding.get('mitre_valid', '?')}")
    print(f"  AI Confidence  : {finding.get('ai_confidence', '?')}")

    iocs = finding.get("indicators_of_compromise", [])
    if iocs:
        print(f"\n  IOCs:")
        for ioc in iocs:
            print(f"    → {ioc}")

    steps = finding.get("exploit_steps", [])
    if steps:
        print(f"\n  Exploit Steps:")
        for i, step in enumerate(steps, 1):
            print(f"    {i}. {step}")

    print(f"\n  Remediation: {finding.get('remediation', '?')}")

    sigma = finding.get("sigma_rule", "")
    if sigma:
        print(f"\n  SIGMA Rule:")
        print("  " + "─" * 50)
        for line in sigma.split("\n"):
            print(f"  {line}")
        print("  " + "─" * 50)
        print(f"  SIGMA Valid: {finding.get('sigma_valid', '?')}")


def main():
    print(f"\n{DIVIDER}")
    print(f"  ⚒  Crucible — AI Engine Test")
    print(f"     Where raw findings are forged into detections")
    print(f"{DIVIDER}")

    # Validate config first
    config_ok = validate_config()
    if not config_ok:
        print("\n  ERROR: Fix configuration before running AI tests")
        print("  Make sure ANTHROPIC_API_KEY is set in your .env file")
        return

    # ── Test finding — SQL injection ──────────────────────
    test_finding = {
        "source":       "burp",
        "host_ip":      "192.168.1.105",
        "hostname":     "http://192.168.1.105",
        "port":         "80",
        "protocol":     "http",
        "service_name": "web application",
        "severity":     "High",
        "description": (
            "SQL injection found in the username parameter of /login.php. "
            "Payload: ' OR '1'='1 caused the application to return all users. "
            "Database error messages are exposed. MySQL version 5.0 detected."
        )
    }

    print(f"\n  Input Finding:")
    print(f"  Source      : {test_finding['source']}")
    print(f"  Host        : {test_finding['host_ip']}")
    print(f"  Description : {test_finding['description'][:70]}...")

    # ── Step 1: AI Analysis ───────────────────────────────
    print(f"\n{DIVIDER}")
    print("  Step 1 — AI Analysis (Claude API)")
    print(DIVIDER)

    analysed = analyse_finding(test_finding)

    if analysed.get("ai_error"):
        print(f"\n  AI Error: {analysed['ai_error']}")
        print("  Check your ANTHROPIC_API_KEY in .env")
        return

    print("  ✔ AI analysis complete")

    # ── Step 2: MITRE Validation ──────────────────────────
    print(f"\n{DIVIDER}")
    print("  Step 2 — MITRE ATT&CK Validation")
    print(DIVIDER)

    enriched = enrich_finding(analysed)
    print("  ✔ MITRE validation complete")

    # ── Step 3: SIGMA Rule Generation ────────────────────
    print(f"\n{DIVIDER}")
    print("  Step 3 — SIGMA Rule Generation")
    print(DIVIDER)

    final = generate_sigma_rule(enriched)
    print("  ✔ SIGMA rule generated")

    # ── Final Output ──────────────────────────────────────
    print(f"\n{DIVIDER}")
    print("  Full Crucible Output")
    print(DIVIDER)

    print_finding(final)

    print(f"\n{DIVIDER}")
    print("  Phase 3 AI Engine — working correctly")
    print(f"{DIVIDER}\n")


if __name__ == "__main__":
    main()
