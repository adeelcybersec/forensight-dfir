"""
PDF forensic report generator for ForenSight.

Produces a court-ready incident report containing:
  1. Incident summary (alert and evidence counts)
  2. Attack timeline with timestamps, types, severity, and ML scores
  3. Evidence manifest with SHA-256 fingerprints
  4. Append-only chain-of-custody audit log
  5. ML anomaly summary for flagged traffic flows
"""

import logging
import os
from datetime import datetime
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import HRFlowable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False
    colors = None
    logger.warning("[Report] reportlab is not installed; PDF generation is unavailable")


PAGE_MARGIN = 1.6 * cm
HEADER_BG = colors.HexColor("#16324F") if REPORTLAB_AVAILABLE else None
HEADER_ALT = colors.HexColor("#24577A") if REPORTLAB_AVAILABLE else None
ROW_ALT = colors.HexColor("#EEF5F8") if REPORTLAB_AVAILABLE else None
GRID = colors.HexColor("#C7D5E0") if REPORTLAB_AVAILABLE else None
TEXT_MUTED = colors.HexColor("#51616F") if REPORTLAB_AVAILABLE else None
SEVERITY_COLORS = {
    "critical": colors.HexColor("#B42318") if REPORTLAB_AVAILABLE else None,
    "high": colors.HexColor("#EA580C") if REPORTLAB_AVAILABLE else None,
    "medium": colors.HexColor("#CA8A04") if REPORTLAB_AVAILABLE else None,
    "low": colors.HexColor("#15803D") if REPORTLAB_AVAILABLE else None,
}


def generate_report(
    alerts: List[Dict],
    evidence_items: List[Dict],
    chain_logs: Dict[str, List[Dict]],
    incident_id: str,
    output_path: str,
) -> Optional[str]:
    """
    Build a PDF forensic report and write it to disk.

    Returns the written output path, or None on failure.
    """
    if not REPORTLAB_AVAILABLE:
        logger.error("[Report] Cannot generate PDF because reportlab is missing")
        return None

    try:
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            leftMargin=PAGE_MARGIN,
            rightMargin=PAGE_MARGIN,
            topMargin=PAGE_MARGIN,
            bottomMargin=PAGE_MARGIN,
            pageCompression=0,
        )

        styles = _build_styles()
        story = []

        _add_title(story, styles, incident_id, alerts, evidence_items, chain_logs)
        _add_incident_summary(story, styles, alerts, evidence_items, chain_logs)
        _add_attack_timeline(story, styles, alerts)
        _add_evidence_manifest(story, styles, evidence_items)
        _add_chain_of_custody_section(story, styles, evidence_items, chain_logs)
        _add_ml_summary(story, styles, alerts)
        _add_footer(story, styles)

        doc.build(story)
        logger.info("[Report] PDF written to %s", output_path)
        return output_path
    except Exception as exc:
        logger.exception("[Report] PDF generation failed: %s", exc)
        return None


def _build_styles():
    styles = getSampleStyleSheet()
    styles.add(
        ParagraphStyle(
            "ReportTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=22,
            leading=26,
            textColor=HEADER_BG,
            spaceAfter=4,
        )
    )
    styles.add(
        ParagraphStyle(
            "ReportSubtitle",
            parent=styles["Normal"],
            fontSize=12,
            leading=16,
            textColor=HEADER_ALT,
            spaceAfter=4,
        )
    )
    styles.add(
        ParagraphStyle(
            "Meta",
            parent=styles["Normal"],
            fontSize=8.5,
            leading=11,
            textColor=TEXT_MUTED,
        )
    )
    styles.add(
        ParagraphStyle(
            "SectionTitle",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=16,
            textColor=HEADER_BG,
            spaceBefore=10,
            spaceAfter=6,
        )
    )
    styles.add(
        ParagraphStyle(
            "SectionBody",
            parent=styles["BodyText"],
            fontSize=9,
            leading=12,
            textColor=colors.black,
            spaceAfter=3,
        )
    )
    styles.add(
        ParagraphStyle(
            "SmallMuted",
            parent=styles["Normal"],
            fontSize=7.5,
            leading=10,
            textColor=TEXT_MUTED,
        )
    )
    return styles


def _add_title(story, styles, incident_id, alerts, evidence_items, chain_logs):
    story.append(Paragraph("ForenSight DFIR", styles["ReportTitle"]))
    story.append(Paragraph("Digital Forensic Incident Response Report", styles["ReportSubtitle"]))
    story.append(Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}", styles["Meta"]))
    story.append(Paragraph(f"Incident Scope: {incident_id}", styles["Meta"]))
    story.append(
        Paragraph(
            f"Alerts: {len(alerts)} | Evidence Items: {len(evidence_items)} | Custody Entries: {sum(len(v) for v in chain_logs.values())}",
            styles["Meta"],
        )
    )
    story.append(HRFlowable(width="100%", thickness=2, color=HEADER_BG, spaceBefore=6, spaceAfter=10))


def _add_incident_summary(story, styles, alerts, evidence_items, chain_logs):
    story.append(Paragraph("1. Incident Summary", styles["SectionTitle"]))
    critical = sum(1 for alert in alerts if (alert.get("severity") or "").lower() == "critical")
    high = sum(1 for alert in alerts if (alert.get("severity") or "").lower() == "high")
    medium = sum(1 for alert in alerts if (alert.get("severity") or "").lower() == "medium")
    ml_count = sum(1 for alert in alerts if alert.get("type") == "ml_anomaly")
    custody_count = sum(len(entries) for entries in chain_logs.values())

    summary_rows = [
        ["Metric", "Value"],
        ["Total Alerts", str(len(alerts))],
        ["Critical Severity Alerts", str(critical)],
        ["High Severity Alerts", str(high)],
        ["Medium Severity Alerts", str(medium)],
        ["ML Anomaly Alerts", str(ml_count)],
        ["Evidence Artifacts", str(len(evidence_items))],
        ["Chain of Custody Entries", str(custody_count)],
    ]
    story.append(_build_table(summary_rows, [6.0 * cm, 8.0 * cm]))
    story.append(Spacer(1, 0.4 * cm))
    story.append(
        Paragraph(
            "This report consolidates the alerts detected during the incident window, the evidence collected automatically by the platform, "
            "and the append-only chain-of-custody trail used to preserve forensic integrity.",
            styles["SectionBody"],
        )
    )
    story.append(Spacer(1, 0.2 * cm))


def _add_attack_timeline(story, styles, alerts):
    story.append(Paragraph("2. Attack Timeline", styles["SectionTitle"]))
    timeline_rows = [["Timestamp", "Attack Type", "Source", "Severity", "ML Score"]]

    for alert in _sort_alerts(alerts)[:25]:
        ml_score = alert.get("ml_score")
        timeline_rows.append(
            [
                _short_timestamp(alert.get("created_at")),
                _friendly_attack_type(alert.get("type")),
                alert.get("source") or alert.get("src") or "-",
                (alert.get("severity") or "low").upper(),
                f"{float(ml_score):.2f}" if ml_score is not None else "-",
            ]
        )

    if len(timeline_rows) == 1:
        story.append(Paragraph("No alerts were recorded for the selected scope.", styles["SectionBody"]))
    else:
        story.append(_build_table(timeline_rows, [3.2 * cm, 4.4 * cm, 3.5 * cm, 2.4 * cm, 1.8 * cm], severity_column=3))
    story.append(Spacer(1, 0.3 * cm))


def _add_evidence_manifest(story, styles, evidence_items):
    story.append(Paragraph("3. Evidence Manifest", styles["SectionTitle"]))
    rows = [["Evidence ID", "Type", "SHA-256 (first 24)", "Collected At"]]

    for item in evidence_items[:25]:
        sha256_hash = item.get("sha256_hash") or "-"
        rows.append(
            [
                _truncate(item.get("id") or "-", 18),
                item.get("source_type") or "-",
                f"{sha256_hash[:24]}..." if sha256_hash != "-" else "-",
                _short_timestamp(item.get("collected_at")),
            ]
        )

    if len(rows) == 1:
        story.append(Paragraph("No evidence items were collected.", styles["SectionBody"]))
    else:
        story.append(_build_table(rows, [4.4 * cm, 3.0 * cm, 5.0 * cm, 3.1 * cm]))
    story.append(Spacer(1, 0.3 * cm))


def _add_chain_of_custody_section(story, styles, evidence_items, chain_logs):
    story.append(Paragraph("4. Chain of Custody Log", styles["SectionTitle"]))
    story.append(
        Paragraph(
            "Each custody entry is stored as an append-only record. The platform prevents updates and deletes at the ORM level so the audit trail remains tamper-evident.",
            styles["SectionBody"],
        )
    )

    rows = [["Evidence ID", "Action", "Performed By", "Reason", "Timestamp"]]
    for item in evidence_items[:20]:
        evidence_id = item.get("id")
        for entry in chain_logs.get(evidence_id, [])[:5]:
            rows.append(
                [
                    _truncate(evidence_id or "-", 16),
                    entry.get("action") or "-",
                    entry.get("performed_by") or "system",
                    _truncate(entry.get("reason") or "-", 40),
                    _short_timestamp(entry.get("timestamp")),
                ]
            )

    if len(rows) == 1:
        story.append(Paragraph("No chain-of-custody entries were recorded.", styles["SectionBody"]))
    else:
        story.append(_build_table(rows, [3.5 * cm, 2.6 * cm, 2.8 * cm, 5.0 * cm, 2.8 * cm]))
    story.append(Spacer(1, 0.3 * cm))


def _add_ml_summary(story, styles, alerts):
    story.append(PageBreak())
    story.append(Paragraph("5. ML Anomaly Summary", styles["SectionTitle"]))
    ml_alerts = [alert for alert in alerts if alert.get("type") == "ml_anomaly"]

    if not ml_alerts:
        story.append(Paragraph("No ML anomaly detections were present in the selected report scope.", styles["SectionBody"]))
        return

    scores = [float(alert.get("ml_score") or 0) for alert in ml_alerts]
    avg_score = sum(scores) / len(scores)
    story.append(
        Paragraph(
            f"The anomaly model flagged {len(ml_alerts)} event(s). Average score: {avg_score:.3f}. Highest score: {max(scores):.3f}.",
            styles["SectionBody"],
        )
    )

    rows = [["Source", "Target", "Severity", "Score", "Timestamp"]]
    for alert in _sort_alerts(ml_alerts)[:20]:
        rows.append(
            [
                alert.get("source") or alert.get("src") or "-",
                alert.get("target") or alert.get("dst") or "-",
                (alert.get("severity") or "low").upper(),
                f"{float(alert.get('ml_score') or 0):.3f}",
                _short_timestamp(alert.get("created_at")),
            ]
        )
    story.append(_build_table(rows, [3.2 * cm, 3.2 * cm, 2.4 * cm, 2.2 * cm, 3.6 * cm], severity_column=2))


def _add_footer(story, styles):
    story.append(Spacer(1, 0.4 * cm))
    story.append(HRFlowable(width="100%", thickness=1, color=GRID, spaceAfter=5))
    story.append(
        Paragraph(
            "ForenSight DFIR automated report. Evidence hashes are SHA-256 fingerprints and custody rows are append-only audit entries.",
            styles["SmallMuted"],
        )
    )


def _build_table(rows: List[List[str]], col_widths, severity_column: Optional[int] = None):
    table = Table(rows, colWidths=col_widths, repeatRows=1)
    style_commands = [
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8.5),
        ("FONTSIZE", (0, 1), (-1, -1), 7.8),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, ROW_ALT]),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]

    if severity_column is not None:
        for row_index, row in enumerate(rows[1:], start=1):
            severity = (row[severity_column] or "").lower()
            color = SEVERITY_COLORS.get(severity.lower())
            if color is not None:
                style_commands.append(("BACKGROUND", (severity_column, row_index), (severity_column, row_index), color))
                style_commands.append(("TEXTCOLOR", (severity_column, row_index), (severity_column, row_index), colors.white))

    table.setStyle(TableStyle(style_commands))
    return table


def _friendly_attack_type(value: Optional[str]) -> str:
    if not value:
        return "Unknown"
    return value.replace("_", " ").title()


def _short_timestamp(value: Optional[str]) -> str:
    if not value:
        return "-"
    return str(value).replace("T", " ")[:19]


def _sort_alerts(alerts: List[Dict]) -> List[Dict]:
    return sorted(alerts, key=lambda alert: alert.get("created_at") or "")


def _truncate(value: str, width: int) -> str:
    if len(value) <= width:
        return value
    return f"{value[: width - 3]}..."
