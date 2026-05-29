# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: models.py
#  Purpose: Data models — defines what a valid finding
#           looks like. Used for validation across the app.
# ─────────────────────────────────────────────────────────

from dataclasses import dataclass, field
from typing import List, Optional
from datetime import datetime


@dataclass
class Finding:
    """
    Represents a single security finding in Crucible.
    All fields have sensible defaults so partial data works.
    """

    # ── Source info ───────────────────────────────────────
    source:           str = "unknown"   # nmap | burp | manual
    host_ip:          str = "unknown"
    hostname:         str = "unknown"
    port:             str = "unknown"
    protocol:         str = "unknown"
    service_name:     str = "unknown"
    service_product:  str = "unknown"
    service_version:  str = "unknown"

    # ── Vulnerability info ────────────────────────────────
    vulnerability_name: str = ""
    vulnerability_type: str = "Unknown"
    affected_service:   str = "Unknown"
    attack_vector:      str = "Unknown"
    description:        str = ""
    endpoint:           str = ""
    confidence:         str = ""

    # ── Severity ──────────────────────────────────────────
    severity:    str   = "Unknown"
    cvss_score:  float = 0.0

    # ── MITRE ATT&CK ─────────────────────────────────────
    mitre_technique_id:   str  = ""
    mitre_technique_name: str  = ""
    mitre_tactic:         str  = ""
    mitre_valid:          bool = False
    mitre_url:            str  = ""

    # ── AI Analysis ───────────────────────────────────────
    exploit_steps:            List[str] = field(default_factory=list)
    indicators_of_compromise: List[str] = field(default_factory=list)
    remediation:              str       = ""
    ai_confidence:            str       = "Low"
    ai_error:                 Optional[str] = None

    # ── SIGMA Rule ────────────────────────────────────────
    sigma_rule:  str  = ""
    sigma_valid: bool = False
    sigma_error: Optional[str] = None

    # ── Flags ─────────────────────────────────────────────
    needs_review: bool = False

    # ── Metadata ──────────────────────────────────────────
    created_at: str = field(
        default_factory=lambda: datetime.now().isoformat()
    )

    def to_dict(self):
        """Converts the Finding to a plain dictionary."""
        return {
            "source":                   self.source,
            "host_ip":                  self.host_ip,
            "hostname":                 self.hostname,
            "port":                     self.port,
            "protocol":                 self.protocol,
            "service_name":             self.service_name,
            "service_product":          self.service_product,
            "service_version":          self.service_version,
            "vulnerability_name":       self.vulnerability_name,
            "vulnerability_type":       self.vulnerability_type,
            "affected_service":         self.affected_service,
            "attack_vector":            self.attack_vector,
            "description":              self.description,
            "endpoint":                 self.endpoint,
            "confidence":               self.confidence,
            "severity":                 self.severity,
            "cvss_score":               self.cvss_score,
            "mitre_technique_id":       self.mitre_technique_id,
            "mitre_technique_name":     self.mitre_technique_name,
            "mitre_tactic":             self.mitre_tactic,
            "mitre_valid":              self.mitre_valid,
            "mitre_url":                self.mitre_url,
            "exploit_steps":            self.exploit_steps,
            "indicators_of_compromise": self.indicators_of_compromise,
            "remediation":              self.remediation,
            "ai_confidence":            self.ai_confidence,
            "ai_error":                 self.ai_error,
            "sigma_rule":               self.sigma_rule,
            "sigma_valid":              self.sigma_valid,
            "sigma_error":              self.sigma_error,
            "needs_review":             self.needs_review,
            "created_at":               self.created_at,
        }

    @staticmethod
    def from_dict(data):
        """Creates a Finding from a dictionary."""
        return Finding(
            source=data.get("source", "unknown"),
            host_ip=data.get("host_ip", "unknown"),
            hostname=data.get("hostname", "unknown"),
            port=data.get("port", "unknown"),
            protocol=data.get("protocol", "unknown"),
            service_name=data.get("service_name", "unknown"),
            service_product=data.get("service_product", "unknown"),
            service_version=data.get("service_version", "unknown"),
            vulnerability_name=data.get("vulnerability_name", ""),
            vulnerability_type=data.get("vulnerability_type", "Unknown"),
            affected_service=data.get("affected_service", "Unknown"),
            attack_vector=data.get("attack_vector", "Unknown"),
            description=data.get("description", ""),
            endpoint=data.get("endpoint", ""),
            confidence=data.get("confidence", ""),
            severity=data.get("severity", "Unknown"),
            cvss_score=float(data.get("cvss_score", 0.0)),
            mitre_technique_id=data.get("mitre_technique_id", ""),
            mitre_technique_name=data.get("mitre_technique_name", ""),
            mitre_tactic=data.get("mitre_tactic", ""),
            mitre_valid=bool(data.get("mitre_valid", False)),
            mitre_url=data.get("mitre_url", ""),
            exploit_steps=data.get("exploit_steps", []),
            indicators_of_compromise=data.get("indicators_of_compromise", []),
            remediation=data.get("remediation", ""),
            ai_confidence=data.get("ai_confidence", "Low"),
            ai_error=data.get("ai_error"),
            sigma_rule=data.get("sigma_rule", ""),
            sigma_valid=bool(data.get("sigma_valid", False)),
            sigma_error=data.get("sigma_error"),
            needs_review=bool(data.get("needs_review", False)),
        )

    def severity_score(self):
        """
        Returns a numeric score for sorting by severity.
        Higher = more critical.
        """
        scores = {
            "Critical":      5,
            "High":          4,
            "Medium":        3,
            "Low":           2,
            "Informational": 1,
            "Unknown":       0,
        }
        return scores.get(self.severity, 0)
