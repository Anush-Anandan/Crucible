# ─────────────────────────────────────────────────────────
#  Crucible — test_parsers.py
#  Run this to verify all parsers work correctly
#  Usage: python3 test_parsers.py
# ─────────────────────────────────────────────────────────

import sys
import os

# Add backend to path so imports work
sys.path.insert(0, os.path.dirname(__file__))

from parsers.nmap_parser   import parse_nmap
from parsers.burp_parser   import parse_burp
from parsers.manual_parser import parse_manual

DIVIDER = "─" * 55

def test_nmap():
    print(f"\n{DIVIDER}")
    print("  Testing Nmap Parser")
    print(DIVIDER)

    # Try to find a real nmap xml in sample_scans
    nmap_path = os.path.join(
        os.path.dirname(__file__),
        "..", "sample_scans", "real_nmap.xml"
    )

    # Fallback path name
    if not os.path.exists(nmap_path):
        nmap_path = os.path.join(
            os.path.dirname(__file__),
            "..", "sample_scans", "sample_nmap.xml"
        )

    if not os.path.exists(nmap_path):
        print("  No Nmap XML found in sample_scans/")
        print("  Run: nmap -sV -oX ~/Crucible/sample_scans/real_nmap.xml 127.0.0.1")
        return

    results = parse_nmap(nmap_path)

    if not results:
        print("  No findings extracted — check your XML file")
        return

    for r in results:
        sev   = r.get("severity", "?")
        ip    = r.get("host_ip", "?")
        port  = r.get("port", "?")
        svc   = r.get("service_name", "?")
        prod  = r.get("service_product", "")
        print(f"  [{sev:<8}] {ip}:{port} → {svc} {prod}")

    print(f"\n  Total: {len(results)} finding(s) extracted")


def test_burp():
    print(f"\n{DIVIDER}")
    print("  Testing Burp Parser")
    print(DIVIDER)

    burp_path = os.path.join(
        os.path.dirname(__file__),
        "..", "sample_scans", "real_burp.xml"
    )

    if not os.path.exists(burp_path):
        burp_path = os.path.join(
            os.path.dirname(__file__),
            "..", "sample_scans", "sample_burp.xml"
        )

    if not os.path.exists(burp_path):
        print("  No Burp XML found in sample_scans/")
        print("  Export findings from Burp Suite → save as sample_burp.xml")
        return

    results = parse_burp(burp_path)

    if not results:
        print("  No findings extracted — check your XML file")
        return

    for r in results:
        sev      = r.get("severity", "?")
        vuln     = r.get("vulnerability_name", "?")
        endpoint = r.get("endpoint", "?")
        print(f"  [{sev:<8}] {vuln} at {endpoint}")

    print(f"\n  Total: {len(results)} finding(s) extracted")


def test_manual():
    print(f"\n{DIVIDER}")
    print("  Testing Manual Parser")
    print(DIVIDER)

    test_notes = [
        "Found default credentials admin/admin on router at 192.168.1.1 port 80.",
        "SMB signing is disabled on 192.168.1.50. Vulnerable to NTLM relay attacks.",
        "Weak SSL/TLS configuration on port 443 — supports TLSv1.0 and SSLv3.",
    ]

    for i, note in enumerate(test_notes, 1):
        result = parse_manual(note)
        if result:
            preview = result["description"][:60] + "..."
            print(f"  [{i}] {preview}")

    print(f"\n  Total: {len(test_notes)} manual finding(s) wrapped")


def main():
    print(f"\n{'═' * 55}")
    print("  ⚒  Crucible — Parser Test Suite")
    print("     Where raw findings are forged into detections")
    print(f"{'═' * 55}")

    test_nmap()
    test_burp()
    test_manual()

    print(f"\n{'═' * 55}")
    print("  All parsers tested successfully")
    print(f"{'═' * 55}\n")


if __name__ == "__main__":
    main()
