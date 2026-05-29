# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: parsers/nmap_parser.py
#  Purpose: Parse Nmap XML scan output into findings
# ─────────────────────────────────────────────────────────

import xml.etree.ElementTree as ET


def parse_nmap(file_path):
    """
    Reads a Nmap XML file and returns a list of findings.

    Args:
        file_path (str): Full path to the .xml file

    Returns:
        list: List of finding dictionaries
    """
    findings = []

    # Try to parse the XML file
    try:
        tree = ET.parse(file_path)
        root = tree.getroot()
    except FileNotFoundError:
        print(f"[Crucible][Nmap] ERROR: File not found → {file_path}")
        return []
    except ET.ParseError as e:
        print(f"[Crucible][Nmap] ERROR: Invalid XML → {e}")
        return []

    # Loop through every host in the scan
    for host in root.findall("host"):

        # ── Get IP address ────────────────────────────────
        address_elem = host.find("address[@addrtype='ipv4']")
        if address_elem is None:
            continue
        ip = address_elem.get("addr", "unknown")

        # ── Get hostname if available ─────────────────────
        hostname = "unknown"
        hostname_elem = host.find("hostnames/hostname")
        if hostname_elem is not None:
            hostname = hostname_elem.get("name", "unknown")

        # ── Loop through every port ───────────────────────
        ports_elem = host.find("ports")
        if ports_elem is None:
            continue

        for port in ports_elem.findall("port"):

            # Only process open ports
            state_elem = port.find("state")
            if state_elem is None:
                continue
            if state_elem.get("state") != "open":
                continue

            port_number = port.get("portid", "unknown")
            protocol    = port.get("protocol", "tcp")

            # ── Get service details ───────────────────────
            service_elem    = port.find("service")
            service_name    = "unknown"
            service_product = "unknown"
            service_version = "unknown"

            if service_elem is not None:
                service_name    = service_elem.get("name",    "unknown")
                service_product = service_elem.get("product", "unknown")
                service_version = service_elem.get("version", "unknown")

            # ── Build the finding dictionary ──────────────
            finding = {
                "source":           "nmap",
                "host_ip":          ip,
                "hostname":         hostname,
                "port":             port_number,
                "protocol":         protocol,
                "service_name":     service_name,
                "service_product":  service_product,
                "service_version":  service_version,
                "severity":         _estimate_severity(service_name, port_number),
                "description":      _build_description(
                                        service_name,
                                        service_product,
                                        service_version,
                                        port_number
                                    ),
            }

            findings.append(finding)

    print(f"[Crucible][Nmap] Forged {len(findings)} finding(s) from {file_path}")
    return findings


def _estimate_severity(service_name, port):
    """
    Quick rule-based severity estimate.
    The AI engine will properly analyse this in Phase 3.
    """
    HIGH_SERVICES = [
        "telnet", "ftp", "rsh", "rlogin",
        "vnc", "rdp", "smb", "microsoft-ds",
        "rexec"
    ]
    HIGH_PORTS = [
        "23", "21", "512", "513",
        "514", "445", "3389", "5900"
    ]
    MEDIUM_SERVICES = [
        "http", "smtp", "pop3", "imap",
        "mysql", "postgresql", "mssql",
        "mongodb", "redis", "memcached"
    ]

    svc = service_name.lower()

    if svc in HIGH_SERVICES or port in HIGH_PORTS:
        return "High"
    elif svc in MEDIUM_SERVICES:
        return "Medium"
    else:
        return "Low"


def _build_description(service_name, product, version, port):
    """
    Builds a readable description string.
    This gets sent to the AI engine for deeper analysis.
    """
    desc = f"Open port {port} running {service_name}"

    if product and product != "unknown":
        desc += f" ({product}"
        if version and version != "unknown":
            desc += f" version {version}"
        desc += ")"

    return desc
