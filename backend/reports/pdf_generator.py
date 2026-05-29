# ─────────────────────────────────────────────────────────
#  Crucible — Where raw findings are forged into detections
#  File: reports/pdf_generator.py
#  Purpose: Generate professional PDF reports
#           Red Team Report + SOC Detection Playbook
# ─────────────────────────────────────────────────────────

import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_LEFT, TA_CENTER, TA_JUSTIFY
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer,
    Table, TableStyle, PageBreak, HRFlowable
)
from reportlab.platypus.flowables import Flowable
from reportlab.lib.colors import HexColor

from config import OUTPUT_DIR

# ── Colours ───────────────────────────────────────────────
DARK       = HexColor("#0F172A")
ACCENT     = HexColor("#6366F1")
TEAL       = HexColor("#14B8A6")
CORAL      = HexColor("#F97066")
AMBER      = HexColor("#F59E0B")
TEXT       = HexColor("#1E293B")
TEXT_MID   = HexColor("#475569")
TEXT_LIGHT = HexColor("#94A3B8")
BG_LIGHT   = HexColor("#F8FAFC")
BG_INDIGO  = HexColor("#EEF2FF")
BORDER     = HexColor("#E2E8F0")
WHITE      = colors.white
W, H       = A4

def _esc(text):
    """Escape special XML characters for ReportLab."""
    if not text:
        return ''
    return (
        str(text)
        .replace('&',  '&amp;')
        .replace('<',  '&lt;')
        .replace('>',  '&gt;')
        .replace('"',  '&quot;')
    )




# ── Severity colours ──────────────────────────────────────
def sev_color(severity):
    return {
        "Critical":      HexColor("#DC2626"),
        "High":          CORAL,
        "Medium":        AMBER,
        "Low":           TEAL,
        "Informational": ACCENT,
    }.get(severity, TEXT_LIGHT)


# ── Custom flowables ──────────────────────────────────────
class ColorBar(Flowable):
    def __init__(self, color, height=4):
        super().__init__()
        self.color  = color
        self.bar_h  = height
        self.width  = W - 40*mm
        self.height = height + 2

    def draw(self):
        self.canv.setFillColor(self.color)
        self.canv.rect(0, 0, self.width, self.bar_h,
                       fill=1, stroke=0)


class CoverBlock(Flowable):
    """Full-width cover block for report title page."""
    def __init__(self, title, subtitle, report_type):
        super().__init__()
        self.title       = title
        self.subtitle    = subtitle
        self.report_type = report_type
        self.width       = W - 40*mm
        self.height      = 100*mm

    def draw(self):
        c   = self.canv
        cw  = self.width
        col = CORAL if self.report_type == "redteam" else TEAL

        # Background
        c.setFillColor(DARK)
        c.roundRect(0, 0, cw, self.height, 10, fill=1, stroke=0)

        # Top accent bar
        c.setFillColor(col)
        c.rect(0, self.height - 6, cw, 6, fill=1, stroke=0)

        # Bottom accent bar
        c.setFillColor(ACCENT)
        c.rect(0, 0, cw, 4, fill=1, stroke=0)

        # Decorative circle
        c.setFillColor(HexColor("#1E293B"))
        c.circle(cw - 30, self.height - 30, 45, fill=1, stroke=0)
        c.setFillColor(col)
        c.setLineWidth(0.5)
        c.circle(cw - 30, self.height - 30, 28,
                 fill=0, stroke=1)

        # Tool name
        c.setFillColor(col)
        c.setFont("Helvetica-Bold", 10)
        c.drawString(20, self.height - 24, "⚒  CRUCIBLE")

        # Report title
        c.setFillColor(WHITE)
        c.setFont("Helvetica-Bold", 22)
        c.drawString(20, self.height - 52, self.title)

        # Subtitle
        c.setFillColor(HexColor("#CBD5E1"))
        c.setFont("Helvetica", 11)
        c.drawString(20, self.height - 70, self.subtitle)

        # Date
        c.setFillColor(TEXT_LIGHT)
        c.setFont("Helvetica", 9)
        c.drawString(20, 14,
            f"Generated: {datetime.now().strftime('%d %B %Y  %H:%M')}"
        )
        c.drawRightString(cw - 20, 14,
            "Where raw findings are forged into detections"
        )


# ── Styles ────────────────────────────────────────────────
def make_styles():
    def s(name, **kw):
        return ParagraphStyle(name, **kw)

    return {
        "h1": s("h1",
            fontName="Helvetica-Bold", fontSize=18,
            textColor=TEXT, spaceBefore=16, spaceAfter=8),
        "h2": s("h2",
            fontName="Helvetica-Bold", fontSize=13,
            textColor=ACCENT, spaceBefore=12, spaceAfter=6),
        "h3": s("h3",
            fontName="Helvetica-Bold", fontSize=11,
            textColor=TEXT, spaceBefore=8, spaceAfter=4),
        "body": s("body",
            fontName="Helvetica", fontSize=10,
            leading=15, textColor=TEXT,
            alignment=TA_JUSTIFY, spaceAfter=6),
        "body_sm": s("body_sm",
            fontName="Helvetica", fontSize=9,
            leading=13, textColor=TEXT_MID, spaceAfter=4),
        "code": s("code",
            fontName="Courier", fontSize=8,
            leading=12, textColor=HexColor("#312E81"),
            backColor=BG_INDIGO, leftIndent=6,
            spaceAfter=4, borderPadding=(3,4,3,4)),
        "caption": s("caption",
            fontName="Helvetica-Oblique", fontSize=8,
            textColor=TEXT_LIGHT,
            alignment=TA_CENTER, spaceAfter=4),
        "label": s("label",
            fontName="Helvetica-Bold", fontSize=8,
            textColor=TEXT_LIGHT, spaceAfter=2),
        "bullet": s("bullet",
            fontName="Helvetica", fontSize=10,
            leading=14, textColor=TEXT,
            leftIndent=12, spaceAfter=3),
    }


# ── Header / Footer ───────────────────────────────────────
def make_hf(report_title, color):
    def hf(canvas, doc):
        canvas.saveState()
        pw = doc.pagesize[0]
        ph = doc.pagesize[1]

        if doc.page == 1:
            canvas.restoreState()
            return

        # Header
        canvas.setFillColor(DARK)
        canvas.rect(0, ph - 14*mm, pw, 14*mm, fill=1, stroke=0)
        canvas.setFillColor(color)
        canvas.rect(0, ph - 14*mm, 4, 14*mm, fill=1, stroke=0)
        canvas.setFillColor(WHITE)
        canvas.setFont("Helvetica-Bold", 8.5)
        canvas.drawString(16*mm, ph - 8.5*mm, "⚒  Crucible")
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(TEXT_LIGHT)
        canvas.drawRightString(
            pw - 16*mm, ph - 8.5*mm, report_title
        )

        # Footer
        canvas.setFillColor(BORDER)
        canvas.rect(
            16*mm, 10*mm, pw - 32*mm, 0.5,
            fill=1, stroke=0
        )
        canvas.setFillColor(TEXT_MID)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(
            16*mm, 6*mm,
            datetime.now().strftime("%d %B %Y")
        )
        canvas.setFillColor(color)
        canvas.setFont("Helvetica-Bold", 8)
        canvas.drawCentredString(pw / 2, 6*mm, str(doc.page))
        canvas.setFillColor(TEXT_LIGHT)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawRightString(
            pw - 16*mm, 6*mm, "Confidential"
        )

        canvas.restoreState()

    return hf


# ── Helper builders ───────────────────────────────────────
def _severity_table_row(label, value, sev=None):
    """Creates a two-column label/value row."""
    col = sev_color(sev) if sev else TEXT
    return [
        Paragraph(
            label,
            ParagraphStyle("l", fontName="Helvetica-Bold",
                           fontSize=9, textColor=TEXT_LIGHT)
        ),
        Paragraph(
            str(value),
            ParagraphStyle("v", fontName="Helvetica",
                           fontSize=9, textColor=col)
        ),
    ]


def _info_table(rows):
    """Renders a clean two-column info table."""
    t = Table(rows, colWidths=[40*mm, (W - 40*mm) - 44*mm])
    t.setStyle(TableStyle([
        ("TOPPADDING",    (0,0), (-1,-1), 5),
        ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ("LEFTPADDING",   (0,0), (-1,-1), 8),
        ("LINEBELOW",     (0,0), (-1,-2), 0.3, BORDER),
        ("BACKGROUND",    (0,0), (-1,-1), BG_LIGHT),
        ("BOX",           (0,0), (-1,-1), 0.5, BORDER),
    ]))
    return t


def _section_header(text, color, styles):
    """Renders a coloured section header."""
    return [
        ColorBar(color, 3),
        Spacer(1, 3*mm),
        Paragraph(text, styles["h2"]),
        Spacer(1, 2*mm),
    ]


# ── Summary stats table ───────────────────────────────────
def _build_summary_table(findings, styles):
    """Builds the executive summary statistics table."""
    total    = len(findings)
    critical = sum(1 for f in findings if f.get("severity") == "Critical")
    high     = sum(1 for f in findings if f.get("severity") == "High")
    medium   = sum(1 for f in findings if f.get("severity") == "Medium")
    low      = sum(1 for f in findings if f.get("severity") == "Low")
    sigma_ok = sum(1 for f in findings if f.get("sigma_valid"))
    mitre_ok = sum(1 for f in findings if f.get("mitre_valid"))

    data = [
        ["Metric", "Count", "Coverage"],
        ["Total Findings",          str(total),    "100%"],
        ["Critical Severity",       str(critical), f"{int(critical/total*100) if total else 0}%"],
        ["High Severity",           str(high),     f"{int(high/total*100) if total else 0}%"],
        ["Medium Severity",         str(medium),   f"{int(medium/total*100) if total else 0}%"],
        ["Low Severity",            str(low),      f"{int(low/total*100) if total else 0}%"],
        ["SIGMA Rules Generated",   str(sigma_ok), f"{int(sigma_ok/total*100) if total else 0}%"],
        ["MITRE ATT&CK Mapped",     str(mitre_ok), f"{int(mitre_ok/total*100) if total else 0}%"],
    ]

    cw = [(W-40*mm)*0.5, (W-40*mm)*0.25, (W-40*mm)*0.25]
    t  = Table(data, colWidths=cw)
    t.setStyle(TableStyle([
        ("BACKGROUND",    (0,0), (-1,0),  DARK),
        ("TEXTCOLOR",     (0,0), (-1,0),  WHITE),
        ("FONTNAME",      (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",      (0,0), (-1,-1), 9),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [WHITE, BG_LIGHT]),
        ("GRID",          (0,0), (-1,-1), 0.3, BORDER),
        ("TOPPADDING",    (0,0), (-1,-1), 5),
        ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ("LEFTPADDING",   (0,0), (-1,-1), 8),
        ("ALIGN",         (1,0), (-1,-1), "CENTER"),
    ]))
    return t


# ── RED TEAM REPORT ───────────────────────────────────────
def generate_redteam_report(findings, session_name="Crucible Scan"):
    """
    Generates the Red Team PDF report.
    Contains: attack paths, CVSSs, exploit steps, remediation.

    Args:
        findings     (list): List of enriched finding dicts
        session_name (str):  Name of the scan session

    Returns:
        str: Path to generated PDF file
    """
    if not findings:
        print("[Crucible][PDF] No findings to report")
        return None

    filename = (
        f"crucible_redteam_"
        f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    )
    filepath = os.path.join(OUTPUT_DIR, filename)

    doc = SimpleDocTemplate(
        filepath, pagesize=A4,
        leftMargin=20*mm, rightMargin=20*mm,
        topMargin=18*mm,  bottomMargin=20*mm,
        title="Crucible Red Team Report",
    )

    styles = make_styles()
    story  = []

    # ── Cover page ────────────────────────────────────────
    story.append(Spacer(1, 4*mm))
    story.append(CoverBlock(
        title       = "Red Team Report",
        subtitle    = session_name,
        report_type = "redteam",
    ))
    story.append(Spacer(1, 8*mm))
    story.append(Paragraph(
        "This report details all vulnerabilities identified during "
        "the penetration test, including attack vectors, exploitation "
        "steps, and remediation recommendations. Each finding is "
        "mapped to the MITRE ATT&CK framework.",
        styles["body"]
    ))
    story.append(Spacer(1, 4*mm))
    story.append(_build_summary_table(findings, styles))
    story.append(PageBreak())

    # ── Findings ──────────────────────────────────────────
    story.append(Paragraph("Findings", styles["h1"]))
    story.append(ColorBar(CORAL, 3))
    story.append(Spacer(1, 4*mm))

    # Sort by severity
    sev_order = {"Critical":0,"High":1,"Medium":2,"Low":3,"Informational":4}
    sorted_findings = sorted(
        findings,
        key=lambda f: sev_order.get(f.get("severity",""),5)
    )

    for i, f in enumerate(sorted_findings, 1):
        sev   = f.get("severity",           "Unknown")
        col   = sev_color(sev)
        vuln  = f.get("vulnerability_type", f.get("vulnerability_name", "Unknown"))
        host  = f.get("host_ip",            "unknown")
        port  = f.get("port",               "")
        cvss  = f.get("cvss_score",         0.0)
        tid   = f.get("mitre_technique_id", "")
        tname = f.get("mitre_technique_name","")
        tact  = f.get("mitre_tactic",       "")
        desc  = f.get("description",        "")
        remed = f.get("remediation",        "")
        steps = f.get("exploit_steps",      [])
        iocs  = f.get("indicators_of_compromise", [])

        # Finding header
        header_data = [[
            Paragraph(
                f'<font color="#FFFFFF"><b>Finding {i} — {vuln}</b></font>',
                ParagraphStyle("fh", fontName="Helvetica-Bold",
                               fontSize=11, textColor=WHITE)
            ),
            Paragraph(
                f'<font color="#FFFFFF"><b>{sev}</b></font>',
                ParagraphStyle("fs", fontName="Helvetica-Bold",
                               fontSize=10, textColor=WHITE,
                               alignment=TA_CENTER)
            ),
        ]]
        ht = Table(header_data,
                   colWidths=[(W-40*mm)-30*mm, 28*mm])
        ht.setStyle(TableStyle([
            ("BACKGROUND",    (0,0), (-1,-1), col),
            ("TOPPADDING",    (0,0), (-1,-1), 8),
            ("BOTTOMPADDING", (0,0), (-1,-1), 8),
            ("LEFTPADDING",   (0,0), (-1,-1), 10),
            ("ALIGN",         (1,0), (1,0),   "CENTER"),
            ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        ]))
        story.append(ht)

        # Finding info table
        info_rows = [
            _severity_table_row("Host",          f"{host}:{port}" if port else host),
            _severity_table_row("CVSS Score",    str(cvss)),
            _severity_table_row("MITRE Technique", f"{tid} — {tname}" if tid else "N/A"),
            _severity_table_row("MITRE Tactic",  tact or "N/A"),
            _severity_table_row("AI Confidence", f.get("ai_confidence","N/A")),
        ]
        story.append(_info_table(info_rows))
        story.append(Spacer(1, 3*mm))

        # Description
        if desc:
            story.append(Paragraph("Description", styles["h3"]))
            story.append(Paragraph(desc, styles["body"]))

        # Exploit steps
        if steps:
            story.append(Paragraph("Exploit Steps", styles["h3"]))
            for j, step in enumerate(steps, 1):
                story.append(Paragraph(f"{j}. {step}", styles["bullet"]))

        # IOCs
        if iocs:
            story.append(Paragraph(
                "Indicators of Compromise", styles["h3"]
            ))
            for ioc in iocs:
                story.append(Paragraph(f"→ {ioc}", styles["bullet"]))

        # Remediation
        if remed:
            story.append(Paragraph("Remediation", styles["h3"]))
            remed_data = [[
                Paragraph(
                    f"✔ {remed}",
                    ParagraphStyle("r", fontName="Helvetica",
                                   fontSize=9, textColor=TEAL,
                                   leading=13)
                )
            ]]
            rt = Table(remed_data, colWidths=[(W-40*mm)])
            rt.setStyle(TableStyle([
                ("BACKGROUND",    (0,0), (-1,-1),
                 HexColor("#F0FDF9")),
                ("LEFTPADDING",   (0,0), (-1,-1), 10),
                ("TOPPADDING",    (0,0), (-1,-1), 8),
                ("BOTTOMPADDING", (0,0), (-1,-1), 8),
                ("BOX",           (0,0), (-1,-1), 0.5, TEAL),
            ]))
            story.append(rt)

        story.append(Spacer(1, 6*mm))
        story.append(HRFlowable(
            width="100%", thickness=0.5, color=BORDER
        ))
        story.append(Spacer(1, 6*mm))

    # Build PDF
    hf = make_hf("Red Team Report", CORAL)
    doc.build(story, onFirstPage=hf, onLaterPages=hf)

    print(f"[Crucible][PDF] ✔ Red Team Report: {filepath}")
    return filepath


# ── SOC PLAYBOOK ──────────────────────────────────────────
def generate_soc_playbook(findings, session_name="Crucible Scan"):
    """
    Generates the SOC Detection Playbook PDF.
    Contains: SIGMA rules, detection logic, response steps.

    Args:
        findings     (list): List of enriched finding dicts
        session_name (str):  Name of the scan session

    Returns:
        str: Path to generated PDF file
    """
    if not findings:
        print("[Crucible][PDF] No findings to report")
        return None

    filename = (
        f"crucible_soc_playbook_"
        f"{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
    )
    filepath = os.path.join(OUTPUT_DIR, filename)

    doc = SimpleDocTemplate(
        filepath, pagesize=A4,
        leftMargin=20*mm, rightMargin=20*mm,
        topMargin=18*mm,  bottomMargin=20*mm,
        title="Crucible SOC Detection Playbook",
    )

    styles = make_styles()
    story  = []

    # ── Cover page ────────────────────────────────────────
    story.append(Spacer(1, 4*mm))
    story.append(CoverBlock(
        title       = "SOC Detection Playbook",
        subtitle    = session_name,
        report_type = "soc",
    ))
    story.append(Spacer(1, 8*mm))
    story.append(Paragraph(
        "This playbook provides ready-to-deploy SIGMA detection "
        "rules for each identified vulnerability, along with "
        "log source requirements, triage steps, and analyst "
        "response guidance. All rules are mapped to MITRE "
        "ATT&CK techniques.",
        styles["body"]
    ))
    story.append(Spacer(1, 4*mm))
    story.append(_build_summary_table(findings, styles))
    story.append(PageBreak())

    # ── Detection rules ───────────────────────────────────
    story.append(Paragraph("Detection Rules", styles["h1"]))
    story.append(ColorBar(TEAL, 3))
    story.append(Spacer(1, 4*mm))

    sev_order = {
        "Critical":0,"High":1,"Medium":2,
        "Low":3,"Informational":4
    }
    sorted_findings = sorted(
        findings,
        key=lambda f: sev_order.get(f.get("severity",""),5)
    )

    for i, f in enumerate(sorted_findings, 1):
        sev   = f.get("severity",              "Unknown")
        col   = sev_color(sev)
        vuln  = f.get("vulnerability_type",
                      f.get("vulnerability_name", "Unknown"))
        host  = f.get("host_ip",               "unknown")
        tid   = f.get("mitre_technique_id",    "")
        tname = f.get("mitre_technique_name",  "")
        tact  = f.get("mitre_tactic",          "")
        sigma = f.get("sigma_rule",            "")
        valid = f.get("sigma_valid",           False)
        iocs  = f.get("indicators_of_compromise", [])
        remed = f.get("remediation",           "")

        # Detection header
        header_data = [[
            Paragraph(
                f'<font color="#FFFFFF">'
                f'<b>Detection {i} — {vuln}</b></font>',
                ParagraphStyle("dh", fontName="Helvetica-Bold",
                               fontSize=11, textColor=WHITE)
            ),
            Paragraph(
                f'<font color="#FFFFFF"><b>{sev}</b></font>',
                ParagraphStyle("ds", fontName="Helvetica-Bold",
                               fontSize=10, textColor=WHITE,
                               alignment=TA_CENTER)
            ),
        ]]
        ht = Table(header_data,
                   colWidths=[(W-40*mm)-30*mm, 28*mm])
        ht.setStyle(TableStyle([
            ("BACKGROUND",    (0,0), (-1,-1), TEAL),
            ("TOPPADDING",    (0,0), (-1,-1), 8),
            ("BOTTOMPADDING", (0,0), (-1,-1), 8),
            ("LEFTPADDING",   (0,0), (-1,-1), 10),
            ("ALIGN",         (1,0), (1,0),   "CENTER"),
            ("VALIGN",        (0,0), (-1,-1), "MIDDLE"),
        ]))
        story.append(ht)

        # Info table
        info_rows = [
            _severity_table_row("Host",           host),
            _severity_table_row("MITRE Technique",
                f"{tid} — {tname}" if tid else "N/A"),
            _severity_table_row("MITRE Tactic",   tact or "N/A"),
            _severity_table_row("SIGMA Valid",
                "✔ Validated" if valid else "⚠ Needs Review"),
        ]
        story.append(_info_table(info_rows))
        story.append(Spacer(1, 3*mm))

        # IOCs
        if iocs:
            story.append(Paragraph(
                "Indicators to Monitor", styles["h3"]
            ))
            for ioc in iocs:
                story.append(
                    Paragraph(f"→ {ioc}", styles["bullet"])
                )
            story.append(Spacer(1, 2*mm))

        # SIGMA rule
        story.append(Paragraph("SIGMA Detection Rule", styles["h3"]))

        if sigma:
            # Rule status badge
            badge_color = TEAL if valid else AMBER
            badge_text  = "✔ Validated" if valid else "⚠ Needs Review"
            badge_data  = [[
                Paragraph(
                    badge_text,
                    ParagraphStyle(
                        "b", fontName="Helvetica-Bold",
                        fontSize=8, textColor=badge_color
                    )
                )
            ]]
            bt = Table(badge_data, colWidths=[(W-40*mm)])
            bt.setStyle(TableStyle([
                ("BACKGROUND", (0,0), (-1,-1),
                 HexColor("#F0FDF9") if valid
                 else HexColor("#FFFBEB")),
                ("LEFTPADDING",   (0,0), (-1,-1), 8),
                ("TOPPADDING",    (0,0), (-1,-1), 4),
                ("BOTTOMPADDING", (0,0), (-1,-1), 4),
            ]))
            story.append(bt)

            # Rule content
            sigma_lines = sigma[:1500]
            if len(sigma) > 1500:
                sigma_lines += "\n... (truncated)"
            safe_sigma = (
                sigma_lines
                .replace("&",  "&amp;")
                .replace("<",  "&lt;")
                .replace(">",  "&gt;")
                .replace('"',  "&quot;")
                .replace("\n", "<br/>")
            )
            story.append(Paragraph(safe_sigma, styles["code"]))
        else:
            story.append(Paragraph(
                "⚠ No SIGMA rule generated — manual rule creation required",
                styles["body_sm"]
            ))

        # Triage steps
        story.append(Paragraph("Analyst Triage Steps", styles["h3"]))
        triage_steps = [
            f"Review logs for IOCs listed above",
            f"Confirm {tact or 'attack'} phase indicators "
            f"using {tid or 'relevant'} technique signatures",
            "Correlate with other alerts in the same timeframe",
            "Check source IP reputation and asset criticality",
            "Escalate to incident response if confirmed",
        ]
        for j, step in enumerate(triage_steps, 1):
            story.append(
                Paragraph(f"{j}. {step}", styles["bullet"])
            )

        # Response recommendation
        if remed:
            story.append(Spacer(1, 2*mm))
            story.append(Paragraph(
                "Remediation", styles["h3"]
            ))
            story.append(Paragraph(
                f"✔ {remed}", styles["body_sm"]
            ))

        story.append(Spacer(1, 6*mm))
        story.append(HRFlowable(
            width="100%", thickness=0.5, color=BORDER
        ))
        story.append(Spacer(1, 6*mm))

    # Build PDF
    hf = make_hf("SOC Detection Playbook", TEAL)
    doc.build(story, onFirstPage=hf, onLaterPages=hf)

    print(f"[Crucible][PDF] ✔ SOC Playbook: {filepath}")
    return filepath


# ── Generate both reports ─────────────────────────────────
def generate_both_reports(findings, session_name="Crucible Scan"):
    """
    Generates both reports in one call.

    Args:
        findings     (list): List of enriched finding dicts
        session_name (str):  Session name for report header

    Returns:
        dict: Paths to both generated PDFs
    """
    print(f"\n[Crucible][PDF] Generating reports for "
          f"{len(findings)} finding(s)...")

    redteam_path = generate_redteam_report(findings, session_name)
    soc_path     = generate_soc_playbook(findings, session_name)

    print(f"[Crucible][PDF] ✔ Both reports generated")

    return {
        "redteam":     redteam_path,
        "soc_playbook": soc_path,
    }
