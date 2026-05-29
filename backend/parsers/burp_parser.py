# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: parsers/burp_parser.py
#  Purpose: Parse Burp Suite XML export into findings
# ─────────────────────────────────────────────────────────

import xml.etree.ElementTree as ET


def parse_burp(file_path):
    """
    Reads a Burp Suite XML export and returns a list of findings.

    Args:
        file_path (str): Full path to Burp XML file

    Returns:
        list: List of finding dictionaries
    """
    findings = []

    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except FileNotFoundError:
        print(f"[Crucible][Burp] ERROR: File not found → {file_path}")
        return []
    except ET.ParseError as e:
        print(f"[Crucible][Burp] ERROR: Invalid XML → {e}")
        return []

    # Each <issue> tag is one web vulnerability finding
    for issue in root.findall("issue"):

        # ── Extract all fields safely ─────────────────────
        name       = _get_text(issue, "name",        "Unknown vulnerability")
        host       = _get_text(issue, "host",        "unknown")
        path       = _get_text(issue, "path",        "/")
        severity   = _get_text(issue, "severity",    "Medium")
        confidence = _get_text(issue, "confidence",  "Tentative")
        detail     = _get_text(issue, "issueDetail", "No details provided")

        # ── Build a clean description for the AI engine ───
        description = (
            f"{name} found at {host}{path}. "
            f"Severity: {severity}. "
            f"Confidence: {confidence}. "
            f"Details: {detail}"
        )

        # ── Build the finding dictionary ──────────────────
        finding = {
            "source":             "burp",
            "host_ip":            _extract_ip(issue),
            "hostname":           host,
            "port":               _extract_port(host),
            "protocol":           "http/https",
            "service_name":       "web application",
            "vulnerability_name": name,
            "endpoint":           path,
            "severity":           severity,
            "confidence":         confidence,
            "description":        description,
            "raw_detail":         detail,
        }

        findings.append(finding)

    print(f"[Crucible][Burp] Forged {len(findings)} finding(s) from {file_path}")
    return findings


def _get_text(element, tag, default=""):
    """Safely get text content from an XML child tag."""
    child = element.find(tag)
    if child is not None and child.text:
        return child.text.strip()
    return default


def _extract_ip(issue):
    """Extract IP address from the host element's attribute."""
    host_elem = issue.find("host")
    if host_elem is not None:
        return host_elem.get("ip", "unknown")
    return "unknown"


def _extract_port(host_str):
    """
    Try to extract port number from a host URL string.
    e.g. 'http://192.168.1.1:8080' → '8080'
    """
    if ":" in host_str:
        parts = host_str.split(":")
        last  = parts[-1].replace("/", "").strip()
        if last.isdigit():
            return last

    # Default ports based on protocol
    if host_str.startswith("https"):
        return "443"
    return "80"
