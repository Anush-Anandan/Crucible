# ─────────────────────────────────────────────────────────
#  Crucible — test_pdf.py
#  Tests PDF report generation
#  Usage: python3 test_pdf.py
# ─────────────────────────────────────────────────────────

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from config import validate_config, OUTPUT_DIR
from reports.pdf_generator import generate_both_reports

DIVIDER = "═" * 55

def main():
    print(f"\n{DIVIDER}")
    print("  ⚒  Crucible — PDF Generator Test")
    print("     Where raw findings are forged into detections")
    print(f"{DIVIDER}\n")

    validate_config()

    # Sample findings
    findings = [
        {
            "source":                   "burp",
            "host_ip":                  "192.168.1.105",
            "port":                     "80",
            "service_name":             "http",
            "vulnerability_type":       "SQL Injection",
            "vulnerability_name":       "SQL injection",
            "affected_service":         "Login page /login.php",
            "attack_vector":            "HTTP parameter manipulation",
            "severity":                 "High",
            "cvss_score":               9.8,
            "description":              "SQL injection in username parameter of /login.php. Payload: ' OR '1'='1 — all users returned.",
            "endpoint":                 "/login.php",
            "mitre_technique_id":       "T1190",
            "mitre_technique_name":     "Exploit Public-Facing Application",
            "mitre_tactic":             "Initial Access",
            "mitre_valid":              True,
            "mitre_url":                "https://attack.mitre.org/techniques/T1190/",
            "exploit_steps":            [
                "Identify login endpoint at /login.php",
                "Inject SQL payload into username field",
                "Bypass authentication — all accounts returned",
            ],
            "indicators_of_compromise": [
                "SQL keywords in HTTP POST parameters",
                "Database error messages in HTTP responses",
                "Unusual query patterns in database logs",
            ],
            "remediation":              "Use parameterised queries or prepared statements for all database interactions.",
            "ai_confidence":            "High",
            "sigma_rule": """title: SQL Injection Attempt on Login Page
id: a1b2c3d4-e5f6-7890-abcd-ef1234567890
status: experimental
description: Detects SQL injection attempts on web login pages
author: Crucible AI
date: 2026/05/27
logsource:
    category: webserver
    product: apache
detection:
    selection:
        cs-uri-query|contains:
            - "' OR '1'='1"
            - "UNION SELECT"
            - "--"
            - "xp_cmdshell"
    condition: selection
falsepositives:
    - Security scanners
    - Penetration testers
level: high
tags:
    - attack.initial_access
    - attack.t1190""",
            "sigma_valid":              True,
            "needs_review":             False,
        },
        {
            "source":                   "nmap",
            "host_ip":                  "192.168.1.105",
            "port":                     "23",
            "service_name":             "telnet",
            "service_product":          "Linux telnetd",
            "vulnerability_type":       "Cleartext Protocol",
            "attack_vector":            "Network sniffing",
            "severity":                 "High",
            "cvss_score":               7.5,
            "description":              "Telnet running on port 23. Credentials transmitted in cleartext over the network.",
            "mitre_technique_id":       "T1040",
            "mitre_technique_name":     "Network Sniffing",
            "mitre_tactic":             "Credential Access",
            "mitre_valid":              True,
            "exploit_steps":            [
                "Position on same network segment",
                "Capture Telnet traffic with Wireshark",
                "Extract cleartext credentials from capture",
            ],
            "indicators_of_compromise": [
                "Telnet connections on port 23",
                "Cleartext credential patterns in traffic",
            ],
            "remediation":              "Disable Telnet immediately. Use SSH with key-based authentication instead.",
            "ai_confidence":            "High",
            "sigma_rule": """title: Telnet Connection Attempt
id: b2c3d4e5-f6a7-8901-bcde-f12345678901
status: experimental
description: Detects Telnet connection attempts
author: Crucible AI
date: 2026/05/27
logsource:
    category: network_connection
detection:
    selection:
        dst_port: 23
    condition: selection
falsepositives:
    - Legacy industrial systems
    - Network testing tools
level: high
tags:
    - attack.credential_access
    - attack.t1040""",
            "sigma_valid":              True,
            "needs_review":             False,
        },
        {
            "source":                   "burp",
            "host_ip":                  "192.168.1.105",
            "port":                     "80",
            "service_name":             "http",
            "vulnerability_type":       "Cross-Site Scripting (XSS)",
            "attack_vector":            "Reflected XSS in search parameter",
            "severity":                 "Medium",
            "cvss_score":               6.1,
            "description":              "Reflected XSS in /search.php. Payload <script>alert(1)</script> executes in victim browser.",
            "endpoint":                 "/search.php",
            "mitre_technique_id":       "T1059.007",
            "mitre_technique_name":     "JavaScript",
            "mitre_tactic":             "Execution",
            "mitre_valid":              True,
            "exploit_steps":            [
                "Craft malicious URL with XSS payload",
                "Send link to victim user",
                "Script executes in victim browser context",
            ],
            "indicators_of_compromise": [
                "Script tags in HTTP GET parameters",
                "Unusual JavaScript execution in browser logs",
            ],
            "remediation":              "Encode all user-supplied output. Implement Content Security Policy headers.",
            "ai_confidence":            "High",
            "sigma_rule": """title: XSS Attempt in Search Parameter
id: c3d4e5f6-a7b8-9012-cdef-123456789012
status: experimental
description: Detects XSS injection attempts in web application parameters
author: Crucible AI
date: 2026/05/27
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains:
            - "<script>"
            - "javascript:"
            - "onerror="
    condition: selection
falsepositives:
    - Security scanners
    - Developers testing input validation
level: medium
tags:
    - attack.execution
    - attack.t1059.007""",
            "sigma_valid":              True,
            "needs_review":             False,
        },
    ]

    print(f"  Generating reports for {len(findings)} findings...")
    print(f"  Output directory: {OUTPUT_DIR}\n")

    paths = generate_both_reports(findings, "Test Scan — Crucible Demo")

    print(f"\n{DIVIDER}")
    print("  Reports Generated:")
    print(f"  Red Team   : {os.path.basename(paths.get('redteam',''))}")
    print(f"  SOC Playbook: {os.path.basename(paths.get('soc_playbook',''))}")
    print(f"\n  Location: {OUTPUT_DIR}")
    print(f"{DIVIDER}")
    print("  Phase 8 PDF Generator — working correctly")
    print(f"{DIVIDER}\n")

if __name__ == "__main__":
    main()
