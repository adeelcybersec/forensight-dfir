"""PDF incident report (ReportLab): cover, summary, timeline, IOCs, ATT&CK, evidence, advice."""

from __future__ import annotations

import io
from collections import Counter
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app import __version__
from app.db import Incident, utcnow
from app.detection.attack import RECOMMENDATIONS, tactic_of, technique_name

SEV_COLOURS = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#a16207"),
    "low": colors.HexColor("#1d4ed8"),
    "info": colors.HexColor("#475569"),
}


def _p(text: object, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape(str(text)), style)  # escape: user text must never become markup


def _table(rows: list[list[Any]], widths: list[float], body: ParagraphStyle) -> Table:
    data = [[_p(c, body) for c in r] for r in rows]
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ]
        )
    )
    return t


def build_incident_report(incident: Incident, examiner: str, chain: dict) -> bytes:
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=8.5, leading=11)
    h1, h2 = ss["Title"], ss["Heading2"]
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, title=f"Incident {incident.id}"
    )
    alerts = sorted(incident.alerts, key=lambda a: a.first_seen or a.created_at)
    story: list = []

    # Cover
    story += [
        Spacer(1, 50 * mm),
        _p("ForenSight DFIR — Incident Report", h1),
        Spacer(1, 8 * mm),
        _p(f"Incident #{incident.id}: {incident.title}", h2),
        _p(f"Severity: {incident.severity.upper()}    Status: {incident.status}", body),
        _p(f"Assignee: {incident.assignee or 'unassigned'}", body),
        _p(f"Generated {utcnow().isoformat(timespec='seconds')}Z by {examiner}", body),
        _p(f"ForenSight v{__version__}", body),
    ]
    if incident.is_demo:
        story.append(_p("DEMO DATA — synthetic dataset, not a real incident.", h2))
    story.append(PageBreak())

    # Executive summary
    sev = Counter(a.severity for a in alerts)
    techniques = sorted({t for a in alerts for t in a.techniques})
    story += [
        _p("1. Executive summary", h2),
        _p(incident.summary or "No analyst summary recorded.", body),
        _p(
            f"{len(alerts)} alert(s): "
            + ", ".join(f"{n} {s}" for s, n in sev.most_common())
            + f". {len(incident.evidence)} evidence item(s). "
            f"ATT&CK techniques observed: {', '.join(techniques) or 'none'}.",
            body,
        ),
        Spacer(1, 4 * mm),
    ]

    # Timeline
    story.append(_p("2. Timeline", h2))
    rows: list[list[Any]] = [["Time (UTC)", "Severity", "Detection", "Source", "Destination"]]
    for a in alerts[:200]:
        ts = a.first_seen or a.created_at
        dst = f"{a.dst_ip or '-'}{':' + str(a.dst_port) if a.dst_port else ''}"
        rows.append([ts.isoformat(timespec="seconds"), a.severity, a.title, a.src_ip or "-", dst])
    story += [_table(rows, [35 * mm, 18 * mm, 55 * mm, 32 * mm, 40 * mm], body), Spacer(1, 4 * mm)]

    # IOCs
    story.append(_p("3. Indicators of compromise", h2))
    iocs = Counter(ip for a in alerts for ip in (a.src_ip, a.dst_ip) if ip)
    rows = [["Indicator", "Type", "Alerts referencing it"]] + [
        [ip, "IPv4/IPv6", n] for ip, n in iocs.most_common(50)
    ]
    story += [_table(rows, [60 * mm, 30 * mm, 50 * mm], body), Spacer(1, 4 * mm)]

    # ATT&CK
    story.append(_p("4. MITRE ATT&CK mapping", h2))
    rows = [["Technique", "Name", "Tactic", "Alerts"]]
    tcount = Counter(t for a in alerts for t in a.techniques)
    rows += [[t, technique_name(t), tactic_of(t), n] for t, n in sorted(tcount.items())]
    story += [_table(rows, [25 * mm, 75 * mm, 45 * mm, 20 * mm], body), Spacer(1, 4 * mm)]

    # Evidence
    story.append(_p("5. Evidence and chain of custody", h2))
    rows = [["Evidence", "SHA-256", "MD5", "Collected"]]
    for ev in incident.evidence:
        rows.append(
            [
                ev.name,
                ev.sha256,
                ev.md5,
                f"{ev.collected_at.isoformat(timespec='seconds')} by {ev.collected_by}",
            ]
        )
    story += [
        _table(rows, [35 * mm, 70 * mm, 40 * mm, 35 * mm], body),
        _p(
            f"Custody log hash chain: {'VALID' if chain.get('valid') else 'BROKEN'} "
            f"({chain.get('entries_checked', 0)} entries checked).",
            body,
        ),
        Spacer(1, 4 * mm),
    ]

    # Notes and recommendations
    story.append(_p("6. Analyst notes", h2))
    for n in incident.notes:
        story.append(_p(f"{n.created_at.isoformat(timespec='minutes')} {n.author}: {n.body}", body))
    if not incident.notes:
        story.append(_p("None.", body))
    story.append(_p("7. Recommendations", h2))
    for t in techniques:
        if t in RECOMMENDATIONS:
            story.append(_p(f"{t} {technique_name(t)}: {RECOMMENDATIONS[t]}", body))
    story.append(
        _p(
            "Preserve the exported evidence bundle and keep its manifest hashes with the case file.",
            body,
        )
    )

    doc.build(story)
    return buf.getvalue()
