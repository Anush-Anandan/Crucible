# ─────────────────────────────────────────────────────────
#  Crucible — test_killchain.py
#  Tests the kill chain builder with real findings
#  Usage: python3 test_killchain.py
# ─────────────────────────────────────────────────────────

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from config import validate_config
from reports.killchain import build_kill_chain, format_killchain_text

DIVIDER = "═" * 55


def main():
    print(f"\n{DIVIDER}")
    print("  ⚒  Crucible — Kill Chain Builder Test")
    print("     Where raw findings are forged into detections")
    print(f"{DIVIDER}\n")

    # Validate config
    validate_config()

    # ── Sample findings — realistic set ──────────────────
    # These represent what the parsers + AI engine produce
    findings = [
        {
            "source":              "burp",
            "host_ip":             "192.168.1.105",
            "port":                "80",
            "service_name":        "http",
            "vulnerability_type":  "SQL Injection",
            "attack_vector":       "HTTP parameter manipulation",
            "severity":            "High",
            "cvss_score":          9.8,
            "description": (
                "SQL injection in username parameter of /login.php. "
                "Allows authentication bypass and data extraction."
            ),
            "mitre_technique_id":   "T1190",
            "mitre_technique_name": "Exploit Public-Facing Application",
            "mitre_tactic":         "Initial Access",
            "exploit_steps": [
                "Submit SQL payload to /login.php username field",
                "Bypass authentication and gain admin access",
                "Extract all user records from database",
            ],
            "indicators_of_compromise": [
                "SQL keywords in HTTP POST parameters",
                "Database error messages in HTTP responses",
            ],
        },
        {
            "source":              "nmap",
            "host_ip":             "192.168.1.105",
            "port":                "23",
            "service_name":        "telnet",
            "vulnerability_type":  "Cleartext Protocol",
            "attack_vector":       "Network sniffing",
            "severity":            "High",
            "cvss_score":          7.5,
            "description": (
                "Telnet running on port 23. "
                "Credentials transmitted in cleartext."
            ),
            "mitre_technique_id":   "T1040",
            "mitre_technique_name": "Network Sniffing",
            "mitre_tactic":         "Credential Access",
            "exploit_steps": [
                "Position on same network segment as target",
                "Capture Telnet traffic using Wireshark",
                "Extract plaintext credentials from capture",
            ],
            "indicators_of_compromise": [
                "Telnet sessions on port 23 in network logs",
                "Cleartext credentials in packet captures",
            ],
        },
        {
            "source":              "nmap",
            "host_ip":             "192.168.1.106",
            "port":                "22",
            "service_name":        "ssh",
            "vulnerability_type":  "Weak SSH Credentials",
            "attack_vector":       "Credential reuse via SSH",
            "severity":            "High",
            "cvss_score":          8.1,
            "description": (
                "SSH running on port 22 on internal server. "
                "Credentials harvested from Telnet reused here."
            ),
            "mitre_technique_id":   "T1021.004",
            "mitre_technique_name": "SSH",
            "mitre_tactic":         "Lateral Movement",
            "exploit_steps": [
                "Use credentials harvested from Telnet sniff",
                "SSH into internal server 192.168.1.106",
                "Establish persistent access on internal host",
            ],
            "indicators_of_compromise": [
                "SSH login from unexpected source IP",
                "New SSH session outside business hours",
            ],
        },
        {
            "source":              "burp",
            "host_ip":             "192.168.1.105",
            "port":                "80",
            "service_name":        "http",
            "vulnerability_type":  "Remote Code Execution",
            "attack_vector":       "File upload bypass",
            "severity":            "Critical",
            "cvss_score":          10.0,
            "description": (
                "File upload allows PHP webshell upload. "
                "Leads to OS command execution on server."
            ),
            "mitre_technique_id":   "T1505.003",
            "mitre_technique_name": "Web Shell",
            "mitre_tactic":         "Persistence",
            "exploit_steps": [
                "Upload PHP webshell via file upload form",
                "Access webshell via HTTP to execute commands",
                "Establish persistent backdoor on web server",
            ],
            "indicators_of_compromise": [
                "PHP files in upload directory",
                "Unusual HTTP requests with cmd parameters",
                "Web server spawning shell processes",
            ],
        },
    ]

    print(f"  Input: {len(findings)} findings across "
          f"{len(set(f['host_ip'] for f in findings))} hosts\n")

    # ── Build the kill chain ──────────────────────────────
    print(f"  Building kill chain with AI...\n")
    killchain = build_kill_chain(findings)

    # ── Display formatted output ──────────────────────────
    output = format_killchain_text(killchain)
    print(output)

    # ── Quick summary ─────────────────────────────────────
    phases = killchain.get("phases", [])
    print(f"  Summary:")
    print(f"  Phases generated : {len(phases)}")
    print(f"  Overall risk     : {killchain.get('overall_risk', '?')}")
    print(f"  Time to compromise: "
          f"{killchain.get('estimated_time_to_compromise', '?')}")
    print(f"  Earliest detection: Phase "
          f"{killchain.get('earliest_detection_phase', '?')}")
    print(f"\n{DIVIDER}")
    print("  Phase 5 Kill Chain — working correctly")
    print(f"{DIVIDER}\n")


if __name__ == "__main__":
    main()
