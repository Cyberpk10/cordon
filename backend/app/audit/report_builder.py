"""Renders an Audit Mode evidence pack as JSON and PDF from the same ReportContext —
a cover page/section (framework, period, generated-at, methodology, integrity line),
then a per-control evidence table. Uses reportlab for the PDF (BSD-licensed, pure-pip
install, no system binary dependency like weasyprint/wkhtmltopdf would need).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from io import BytesIO
from pathlib import Path
from xml.sax.saxutils import escape as _xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.audit.aggregation import ControlEvidence, InvestigationEvidence
from app.core.defang import defang_payload, defang_text

NAVY = colors.HexColor("#0f172a")
SLATE_BORDER = colors.HexColor("#cbd5e1")
SLATE_ROW = colors.HexColor("#f8fafc")
MUTED_GRAY = colors.HexColor("#64748b")

# Own copy (not a cross-import from app.reports) so this module stays self-contained — see
# that module's docstring for why the Security & Compliance Report uses a different, dark
# visual identity instead of this evidence pack's plain light/print styling.
_LOGO_PATH = Path(__file__).parent / "assets" / "cordon-logo.png"

METHODOLOGY_NOTE = (
    "This evidence pack aggregates Cordon case analyses whose automated, rule-based indicators "
    "map to each control in the selected framework, for the stated period. A control is marked "
    '"Operating" if at least one supporting case was detected in this period. Sample case '
    "references are the most recent supporting cases (up to 5), included for auditor "
    "spot-checking. Indicator-to-control mappings are defined in "
    "backend/app/mapping/frameworks/. This reflects automated detections only and is not a "
    "substitute for full control testing or manual review."
)

# `framework_version` (loaded from each framework YAML's own `version:` field) is Cordon's
# own internal mapping-pack revision number — it tracks how many times backend/app/mapping/
# frameworks/<framework>.yaml has been revised, NOT the real-world standard's own version
# (compare: MITRE ATT&CK is at v16+, this reads "v1.9"; NIST CSF 2.0's real version is
# already in `framework_name` itself). The PDF label below says so explicitly so no reader
# mistakes "v1.9" for a claim about ATT&CK's actual version.
NO_EVIDENCE_NOTE = (
    '"No evidence" means no threats mapping to this control were detected during the '
    "period — not a control failure or gap."
)


@dataclass(frozen=True)
class ReportContext:
    framework_key: str
    framework_name: str
    framework_version: str
    account_name: str
    period_start: datetime
    period_end: datetime
    generated_at: datetime
    controls: list[ControlEvidence]
    total_controls: int
    operating_controls: int
    total_supporting_cases: int
    # M10 Stage 1 — agentic investigations generated in this period, regardless of framework
    # (an investigation isn't framework-specific, so it's not folded into `controls` above).
    investigations: list[InvestigationEvidence] = field(default_factory=list)



def xml_escape(text: str) -> str:
    """Escape for reportlab markup, defanged first: PDF viewers auto-link plain URLs."""
    return _xml_escape(defang_text(text))

def _integrity_text(ctx: ReportContext) -> str:
    return (
        f"Integrity: generated at {ctx.generated_at:%Y-%m-%d %H:%M:%S} UTC · "
        f"{ctx.total_controls} controls evaluated · {ctx.operating_controls} operating · "
        f"{ctx.total_supporting_cases} supporting cases referenced."
    )


def build_json_report(ctx: ReportContext) -> bytes:
    payload = {
        "aegis_audit_evidence_pack": {
            "framework_key": ctx.framework_key,
            "framework_name": ctx.framework_name,
            "framework_version": ctx.framework_version,
            "account_name": ctx.account_name,
            "period_start": ctx.period_start.isoformat(),
            "period_end": ctx.period_end.isoformat(),
            "generated_at": ctx.generated_at.isoformat(),
            "methodology": METHODOLOGY_NOTE,
            "integrity": {
                "generated_at": ctx.generated_at.isoformat(),
                "total_controls": ctx.total_controls,
                "operating_controls": ctx.operating_controls,
                "total_supporting_cases": ctx.total_supporting_cases,
            },
            "controls": [
                {
                    "control_id": control.control_id,
                    "control_name": control.control_name,
                    "detection_count": control.detection_count,
                    "operating": control.operating,
                    "sample_cases": [
                        {
                            "id": sample.id,
                            "verdict": sample.verdict,
                            "created_at": sample.created_at.isoformat(),
                        }
                        for sample in control.sample_cases
                    ],
                    "human_risk": (
                        {
                            "campaigns_run": control.human_risk.campaigns_run,
                            "distinct_employees_tested": control.human_risk.distinct_employees_tested,
                            "distinct_employees_trained": control.human_risk.distinct_employees_trained,
                            "sample_campaign_ids": control.human_risk.sample_campaign_ids,
                        }
                        if control.human_risk
                        else None
                    ),
                }
                for control in ctx.controls
            ],
            "investigations": [
                {
                    "id": inv.id,
                    "case_id": inv.case_id,
                    "incident_id": inv.incident_id,
                    "created_at": inv.created_at.isoformat(),
                    "trigger": inv.trigger,
                    "actor": inv.actor,
                    "verdict": inv.verdict,
                    "score": inv.score,
                    "summary": inv.summary,
                    "summary_evidence_strength": inv.summary_evidence_strength,
                    "recommended_steps": inv.recommended_step_titles,
                }
                for inv in ctx.investigations
            ],
        }
    }
    return json.dumps(defang_payload(payload), indent=2).encode("utf-8")


def build_pdf_report(ctx: ReportContext) -> bytes:
    buffer = BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        title=f"Cordon Audit Evidence Pack - {ctx.framework_name}",
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("AegisTitle", parent=styles["Title"], textColor=NAVY)
    heading_style = ParagraphStyle("AegisHeading", parent=styles["Heading2"], textColor=NAVY)

    elements = []
    if _LOGO_PATH.exists():
        logo_size = 0.4 * inch
        logo = Image(str(_LOGO_PATH), width=logo_size, height=logo_size)
        logo.hAlign = "LEFT"
        elements.append(logo)
        elements.append(Spacer(1, 0.08 * inch))

    elements += [
        Paragraph("Cordon — Threat &amp; Compliance Evidence Pack", title_style),
        Spacer(1, 0.15 * inch),
        Paragraph(f"Prepared for: {xml_escape(ctx.account_name)}", styles["Heading3"]),
        # `framework_version` is Cordon's own mapping-pack revision, not the real-world
        # standard's version (see the module-level comment above) - labeled explicitly so
        # "v1.9" is never misread as a claim about MITRE ATT&CK's own version.
        Paragraph(
            f"Framework: {xml_escape(ctx.framework_name)} &middot; Cordon mapping "
            f"v{xml_escape(ctx.framework_version)}",
            styles["Heading3"],
        ),
        Paragraph(f"Period: {ctx.period_start:%Y-%m-%d} – {ctx.period_end:%Y-%m-%d}", styles["Normal"]),
        Paragraph(f"Generated: {ctx.generated_at:%Y-%m-%d %H:%M:%S} UTC", styles["Normal"]),
        Spacer(1, 0.2 * inch),
        Paragraph("Methodology", heading_style),
        Paragraph(METHODOLOGY_NOTE, styles["Normal"]),
        Spacer(1, 0.2 * inch),
        Paragraph(f"<b>{_integrity_text(ctx)}</b>", styles["Normal"]),
        PageBreak(),
        Paragraph("Per-Control Evidence", heading_style),
        Spacer(1, 0.1 * inch),
    ]

    table_data = [["Control ID", "Control Name", "Detections", "Status", "Sample Cases"]]
    for control in ctx.controls:
        sample_text = (
            ", ".join(f"{sample.id[:8]} ({sample.verdict})" for sample in control.sample_cases) or "—"
        )
        table_data.append(
            [
                control.control_id,
                # control_name comes from framework YAML and may contain characters
                # (e.g. "&") that reportlab's Paragraph markup parser would otherwise
                # choke on — same reason framework_name is escaped above.
                Paragraph(xml_escape(control.control_name), styles["BodyText"]),
                str(control.detection_count),
                "Operating" if control.operating else "No evidence",
                Paragraph(xml_escape(sample_text), styles["BodyText"]),
            ]
        )

    table = Table(
        table_data,
        colWidths=[0.9 * inch, 2.2 * inch, 0.7 * inch, 0.9 * inch, 1.8 * inch],
        repeatRows=1,
    )
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.5, SLATE_BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, SLATE_ROW]),
            ]
        )
    )
    elements.append(table)
    elements.append(Spacer(1, 0.08 * inch))
    elements.append(
        Paragraph(
            NO_EVIDENCE_NOTE,
            ParagraphStyle(
                "AegisNoEvidenceNote",
                parent=styles["Normal"],
                fontSize=8,
                leading=10,
                textColor=MUTED_GRAY,
            ),
        )
    )

    human_risk_controls = [c for c in ctx.controls if c.human_risk is not None]
    if human_risk_controls:
        elements.append(Spacer(1, 0.25 * inch))
        elements.append(Paragraph("Human-Risk / Security-Awareness Evidence", heading_style))
        elements.append(Spacer(1, 0.05 * inch))
        for control in human_risk_controls:
            hr = control.human_risk
            samples = ", ".join(cid[:8] for cid in hr.sample_campaign_ids) or "—"
            elements.append(
                Paragraph(
                    f"<b>{xml_escape(control.control_id)}</b> — {hr.campaigns_run} phishing-"
                    f"simulation campaign(s) run, {hr.distinct_employees_tested} employee(s) "
                    f"tested, {hr.distinct_employees_trained} employee(s) flagged for follow-up "
                    f"training this period. Sample campaigns: {xml_escape(samples)}.",
                    styles["Normal"],
                )
            )
            elements.append(Spacer(1, 0.08 * inch))

    if ctx.investigations:
        elements.append(Spacer(1, 0.25 * inch))
        elements.append(Paragraph("Agentic Investigations", heading_style))
        elements.append(
            Paragraph(
                "Each investigation below assembles Cordon's own correlated signals "
                "(sender history, related cases/incidents, threat-intel hits, early-warning "
                "threat level, behavioral findings) for the flagged case or incident, with a "
                "recommended response. Recommendations only — no action listed here executes "
                "automatically; see the methodology note above.",
                styles["Normal"],
            )
        )
        elements.append(Spacer(1, 0.08 * inch))
        for inv in ctx.investigations:
            entity = f"case {inv.case_id[:8]}" if inv.case_id else f"incident {inv.incident_id[:8]}"
            header = (
                f"<b>{xml_escape(entity)}</b> — {xml_escape(inv.verdict)} "
                f"({inv.score}/100), {xml_escape(inv.trigger)} trigger, "
                f"{inv.created_at:%Y-%m-%d}"
            )
            elements.append(Paragraph(header, styles["Normal"]))
            if inv.summary:
                strength = f" (evidence: {inv.summary_evidence_strength})" if inv.summary_evidence_strength else ""
                elements.append(
                    Paragraph(xml_escape(inv.summary) + xml_escape(strength), styles["BodyText"])
                )
            if inv.recommended_step_titles:
                steps_text = "; ".join(inv.recommended_step_titles)
                elements.append(
                    Paragraph(f"Recommended response: {xml_escape(steps_text)}", styles["BodyText"])
                )
            elements.append(Spacer(1, 0.1 * inch))

    doc.build(elements)
    return buffer.getvalue()
