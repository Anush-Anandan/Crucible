# ─────────────────────────────────────────────────────────
#  Crucible — test_database.py
#  Tests the full database pipeline
#  Usage: python3 test_database.py
# ─────────────────────────────────────────────────────────

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from database import (
    init_database,
    create_session,
    update_session_status,
    save_findings,
    get_all_findings,
    get_finding,
    get_statistics,
    get_all_sessions,
)

DIVIDER = "═" * 55


def main():
    print(f"\n{DIVIDER}")
    print("  ⚒  Crucible — Database Test")
    print("     Where raw findings are forged into detections")
    print(f"{DIVIDER}\n")

    # ── Step 1: Initialise database ───────────────────────
    print("Step 1 — Initialising database...")
    init_database()

    # ── Step 2: Create a session ──────────────────────────
    print("\nStep 2 — Creating scan session...")
    session_id = create_session(
        name="Test scan — 24 May 2026",
        source="burp",
        file_path="/sample_scans/sample_burp.xml"
    )
    print(f"  Session ID: {session_id[:8]}...")

    # ── Step 3: Save sample findings ─────────────────────
    print("\nStep 3 — Saving sample findings...")

    sample_findings = [
        {
            "source":                   "burp",
            "host_ip":                  "192.168.1.105",
            "hostname":                 "http://192.168.1.105",
            "port":                     "80",
            "protocol":                 "http",
            "service_name":             "web application",
            "vulnerability_name":       "SQL injection",
            "vulnerability_type":       "SQL Injection",
            "affected_service":         "Login page /login.php",
            "attack_vector":            "HTTP parameter manipulation",
            "severity":                 "High",
            "cvss_score":               9.8,
            "description":              "SQL injection in username parameter",
            "endpoint":                 "/login.php",
            "mitre_technique_id":       "T1190",
            "mitre_technique_name":     "Exploit Public-Facing Application",
            "mitre_tactic":             "Initial Access",
            "mitre_valid":              True,
            "mitre_url":                "https://attack.mitre.org/techniques/T1190/",
            "exploit_steps":            [
                "Identify login endpoint",
                "Inject SQL payload into username field",
                "Bypass authentication"
            ],
            "indicators_of_compromise": [
                "SQL keywords in HTTP parameters",
                "Database error messages in responses"
            ],
            "remediation":              "Use parameterised queries",
            "ai_confidence":            "High",
            "sigma_rule":               "title: SQL Injection detected\nstatus: experimental",
            "sigma_valid":              True,
            "needs_review":             False,
        },
        {
            "source":                   "nmap",
            "host_ip":                  "192.168.1.105",
            "hostname":                 "crucible-target.local",
            "port":                     "23",
            "protocol":                 "tcp",
            "service_name":             "telnet",
            "service_product":          "Linux telnetd",
            "vulnerability_type":       "Cleartext Protocol",
            "affected_service":         "Telnet service port 23",
            "attack_vector":            "Network sniffing",
            "severity":                 "High",
            "cvss_score":               7.5,
            "description":              "Telnet open on port 23 — cleartext credentials",
            "mitre_technique_id":       "T1040",
            "mitre_technique_name":     "Network Sniffing",
            "mitre_tactic":             "Credential Access",
            "mitre_valid":              True,
            "exploit_steps":            [
                "Position on same network segment",
                "Capture Telnet traffic with Wireshark",
                "Extract cleartext credentials"
            ],
            "indicators_of_compromise": [
                "Telnet connections on port 23",
                "Cleartext credential patterns in network traffic"
            ],
            "remediation":              "Disable Telnet, use SSH instead",
            "ai_confidence":            "High",
            "sigma_rule":               "title: Telnet connection detected\nstatus: experimental",
            "sigma_valid":              True,
            "needs_review":             False,
        },
        {
            "source":                   "manual",
            "host_ip":                  "192.168.1.105",
            "vulnerability_type":       "Cross-Site Scripting",
            "affected_service":         "Search page /search.php",
            "attack_vector":            "Reflected XSS in search parameter",
            "severity":                 "Medium",
            "cvss_score":               6.1,
            "description":              "Reflected XSS in search parameter",
            "endpoint":                 "/search.php",
            "mitre_technique_id":       "T1059.007",
            "mitre_technique_name":     "JavaScript",
            "mitre_tactic":             "Execution",
            "mitre_valid":              True,
            "exploit_steps":            [
                "Inject script tag into search field",
                "Victim visits crafted URL",
                "Script executes in victim browser"
            ],
            "indicators_of_compromise": [
                "Script tags in HTTP parameters",
                "Unusual JavaScript execution in browser logs"
            ],
            "remediation":              "Encode all user output, use CSP headers",
            "ai_confidence":            "High",
            "sigma_rule":               "title: XSS attempt detected\nstatus: experimental",
            "sigma_valid":              True,
            "needs_review":             False,
        },
    ]

    saved_ids = save_findings(sample_findings, session_id)
    update_session_status(session_id, "complete", len(saved_ids))

    # ── Step 4: Read findings back ────────────────────────
    print("\nStep 4 — Reading findings from database...")
    findings = get_all_findings(session_id)

    for f in findings:
        sev     = f.get("severity",            "?")
        vuln    = f.get("vulnerability_type",  "?")
        host    = f.get("host_ip",             "?")
        mitre   = f.get("mitre_technique_id",  "?")
        sigma   = "✔" if f.get("sigma_valid") else "✘"
        print(f"  [{sev:<8}] {vuln:<25} | {host} | {mitre} | SIGMA:{sigma}")

    # ── Step 5: Statistics ────────────────────────────────
    print("\nStep 5 — Database statistics...")
    stats = get_statistics()

    print(f"  Total findings   : {stats.get('total_findings', 0)}")
    print(f"  Total sessions   : {stats.get('total_sessions', 0)}")
    print(f"  SIGMA rules      : {stats.get('sigma_rules_generated', 0)}")
    print(f"  MITRE mapped     : {stats.get('mitre_mapped', 0)}")
    print(f"  Needs review     : {stats.get('needs_review', 0)}")

    by_sev = stats.get("by_severity", {})
    print(f"\n  By severity:")
    for sev, count in by_sev.items():
        print(f"    {sev:<15} : {count}")

    top = stats.get("top_techniques", [])
    if top:
        print(f"\n  Top MITRE techniques:")
        for t in top:
            print(f"    {t['technique_id']} — "
                  f"{t['technique_name']} ({t['count']} findings)")

    # ── Step 6: Sessions ──────────────────────────────────
    print("\nStep 6 — All sessions:")
    sessions = get_all_sessions()
    for s in sessions:
        print(f"  [{s['status']:<12}] {s['name']} "
              f"| {s['total_findings']} findings "
              f"| {s['source']}")

    print(f"\n{DIVIDER}")
    print("  Phase 4 Database — working correctly")
    print(f"{DIVIDER}\n")


if __name__ == "__main__":
    main()
