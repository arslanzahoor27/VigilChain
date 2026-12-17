import html
import io
from datetime import datetime, timedelta
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from database.db import get_connection
from security.log_verifier import verify_audit_log


FONT_SERIF = "Times-Roman"
FONT_SERIF_BOLD = "Times-Bold"

NAVY_INK = "#0F172A"
SLATE_INK = "#334155"
MUTED_INK = "#64748B"
EMERALD_ACCENT = "#059669"
TEAL_ACCENT = "#0284C7"
AMBER_ACCENT = "#D97706"
RED_ACCENT = "#DC2626"
PURPLE_ACCENT = "#7C3AED"
SOFT_PANEL = "#F8FAFC"
BORDER_LIGHT = "#CBD5E1"

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]


def _parse_timestamp(ts_str: str) -> datetime | None:
    if not ts_str:
        return None
    cleaned = str(ts_str).strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1]
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y-%m-%d %H:%M",
    ):
        try:
            return datetime.strptime(cleaned[:26], fmt)
        except ValueError:
            continue
    return None


def _classify_severity(event_dict: dict, multi_file_modified: bool) -> str:
    """
    Severity rules:
    - Critical: File deletion / removal or canary/decoy trap hit
    - High: Multiple files (2+) modified in tracked events
    - Medium: Single file modified / renamed / moved
    - Low: Harmless / non-destructive action (e.g., file creation)
    """
    action = str(event_dict.get("event_type", "")).lower()
    file_path = str(event_dict.get("file_path", "")).lower()
    raw_sev = str(event_dict.get("severity", "")).strip().lower()

    if (
        "delet" in action
        or "remov" in action
        or "unlink" in action
        or "canary" in file_path
        or "decoy" in file_path
        or raw_sev == "critical"
    ):
        return "Critical"

    if multi_file_modified and (
        "modif" in action or "edit" in action or "change" in action
    ):
        return "High"

    if raw_sev == "high":
        return "High"

    if (
        "modif" in action
        or "edit" in action
        or "change" in action
        or "renam" in action
        or "mov" in action
    ):
        return "Medium"

    if raw_sev == "medium":
        return "Medium"

    return "Low"


def _build_shield_v_logo() -> io.BytesIO:
    """Draws the VigilChain Shield + V emblem on a clean transparent canvas."""
    fig, ax = plt.subplots(figsize=(1.1, 1.1), dpi=240)
    fig.patch.set_alpha(0.0)
    ax.set_facecolor("none")
    ax.set_xlim(-1.3, 1.3)
    ax.set_ylim(-1.4, 1.3)
    ax.axis("off")

    shield_x = [0.0, 0.95, 0.95, 0.55, 0.0, -0.55, -0.95, -0.95, 0.0]
    shield_y = [1.1, 0.72, -0.1, -0.82, -1.25, -0.82, -0.1, 0.72, 1.1]

    ax.fill(shield_x, shield_y, color="#ECFDF5", edgecolor=EMERALD_ACCENT, linewidth=2.4)
    ax.plot(
        [-0.48, 0.0, 0.48],
        [0.45, -0.62, 0.45],
        color=NAVY_INK,
        linewidth=3.4,
        solid_capstyle="round",
        solid_joinstyle="round",
    )

    buf = io.BytesIO()
    fig.savefig(buf, format="png", transparent=True, bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)
    buf.seek(0)
    return buf


def _fetch_telemetry_data():
    now = datetime.now()
    cutoff_1h = now - timedelta(hours=1)
    cutoff_12h = now - timedelta(hours=12)
    cutoff_7d = now - timedelta(days=7)

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, event_type, file_path, severity, event_data,
                   created_at, previous_hash, current_hash
            FROM audit_logs
            ORDER BY id DESC
            """
        ).fetchall()

        baseline_count = 0
        tables = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
        for t in tables:
            if "baseline" in t["name"].lower():
                baseline_count = conn.execute(
                    f'SELECT COUNT(*) as c FROM "{t["name"]}"'
                ).fetchone()["c"]
                break

    raw_events = [dict(r) for r in rows]
    modified_targets = {
        str(e.get("file_path"))
        for e in raw_events
        if "modif" in str(e.get("event_type", "")).lower() and e.get("file_path")
    }
    multi_file_modified = len(modified_targets) >= 2

    all_events = []
    events_1h = []
    events_12h = []
    events_7d = []

    for ev in raw_events:
        dt = _parse_timestamp(ev.get("created_at", ""))
        ev["_dt"] = dt
        ev["severity"] = _classify_severity(ev, multi_file_modified)
        all_events.append(ev)

        if dt is not None and dt >= cutoff_1h:
            events_1h.append(ev)
        if dt is not None and dt >= cutoff_12h:
            events_12h.append(ev)
        if dt is None or dt >= cutoff_7d:
            events_7d.append(ev)

    return {
        "now": now,
        "all_events": all_events,
        "events_1h": events_1h,
        "events_12h": events_12h,
        "events_7d": events_7d,
        "baseline_count": baseline_count,
        "audit_status": verify_audit_log(),
    }


def _build_charts_image(data: dict) -> io.BytesIO:
    """Creates a clean light-themed infographic with 7-Day, 12-Hour, and 1-Hr vs 7-Day Severity."""
    plt.rcParams["font.family"] = "serif"
    plt.rcParams["font.serif"] = ["Times New Roman", "DejaVu Serif", "Georgia"]

    fig = plt.figure(figsize=(10.8, 4.5), dpi=220)
    fig.patch.set_facecolor("#FFFFFF")

    now = data["now"]

    # 1. Last 7 Days Bar Chart
    ax1 = fig.add_subplot(1, 3, 1)
    ax1.set_facecolor(SOFT_PANEL)
    day_labels = []
    day_counts = []
    for i in range(6, -1, -1):
        d = (now - timedelta(days=i)).date()
        day_labels.append(d.strftime("%a\n%d %b"))
        c = sum(1 for e in data["events_7d"] if e["_dt"] and e["_dt"].date() == d)
        day_counts.append(c)

    bars1 = ax1.bar(day_labels, day_counts, color=EMERALD_ACCENT, width=0.55)
    ax1.set_title("7-Day Activity Trend", color=NAVY_INK, fontsize=10, fontweight="bold", pad=10)
    ax1.tick_params(colors=SLATE_INK, labelsize=7.5)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.spines["left"].set_color(BORDER_LIGHT)
    ax1.spines["bottom"].set_color(BORDER_LIGHT)
    ax1.yaxis.get_major_locator().set_params(integer=True)
    for b in bars1:
        h = b.get_height()
        if h > 0:
            ax1.text(
                b.get_x() + b.get_width() / 2,
                h + 0.12,
                str(int(h)),
                ha="center",
                va="bottom",
                color=NAVY_INK,
                fontsize=8,
                fontweight="bold",
            )

    # 2. Last 12 Hours Hourly Chart (Synced with current hour)
    ax2 = fig.add_subplot(1, 3, 2)
    ax2.set_facecolor(SOFT_PANEL)
    hr_labels = []
    hr_counts = []
    current_hour_start = now.replace(minute=0, second=0, microsecond=0)
    for offset in range(11, -1, -1):
        slot_start = current_hour_start - timedelta(hours=offset)
        slot_end = slot_start + timedelta(hours=1)
        hr_labels.append(slot_start.strftime("%I %p").lstrip("0"))
        c = sum(
            1
            for e in data["events_12h"]
            if e["_dt"] and slot_start <= e["_dt"] < slot_end
        )
        hr_counts.append(c)

    ax2.plot(hr_labels, hr_counts, color=TEAL_ACCENT, marker="o", markersize=4, linewidth=2)
    ax2.fill_between(range(len(hr_labels)), hr_counts, color=TEAL_ACCENT, alpha=0.14)
    ax2.set_title("Last 12 Hours (Synced)", color=NAVY_INK, fontsize=10, fontweight="bold", pad=10)
    ax2.tick_params(axis="x", colors=SLATE_INK, labelsize=6.8, rotation=45)
    ax2.tick_params(axis="y", colors=SLATE_INK, labelsize=7.5)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.spines["left"].set_color(BORDER_LIGHT)
    ax2.spines["bottom"].set_color(BORDER_LIGHT)
    ax2.yaxis.get_major_locator().set_params(integer=True)

    # 3. Severity Scale: 7-Day vs Live Last 1 Hour
    ax3 = fig.add_subplot(1, 3, 3)
    ax3.set_facecolor(SOFT_PANEL)
    sev_names = ["Critical", "High", "Medium", "Low"]
    vals_7d = [
        sum(1 for e in data["events_7d"] if e.get("severity") == s) for s in sev_names
    ]
    vals_1h = [
        sum(1 for e in data["events_1h"] if e.get("severity") == s) for s in sev_names
    ]

    y_pos = list(range(len(sev_names)))
    bar_h = 0.34
    b7 = ax3.barh(
        [y - bar_h / 2 for y in y_pos],
        vals_7d,
        height=bar_h,
        color=NAVY_INK,
        label="7-Day Total",
    )
    b1 = ax3.barh(
        [y + bar_h / 2 for y in y_pos],
        vals_1h,
        height=bar_h,
        color=EMERALD_ACCENT,
        label="Last 1 Hr Live",
    )
    ax3.set_yticks(y_pos)
    ax3.set_yticklabels(sev_names, color=NAVY_INK, fontsize=8.5, fontweight="bold")
    ax3.invert_yaxis()
    ax3.set_title("Severity: 7-Day vs Last 1 Hr", color=NAVY_INK, fontsize=10, fontweight="bold", pad=10)
    ax3.tick_params(axis="x", colors=SLATE_INK, labelsize=7.5)
    ax3.spines["top"].set_visible(False)
    ax3.spines["right"].set_visible(False)
    ax3.spines["left"].set_color(BORDER_LIGHT)
    ax3.spines["bottom"].set_color(BORDER_LIGHT)
    ax3.xaxis.get_major_locator().set_params(integer=True)
    ax3.legend(loc="lower right", fontsize=7, frameon=True, facecolor="#FFFFFF")

    for bar in b7:
        w = bar.get_width()
        if w > 0:
            ax3.text(w + 0.12, bar.get_y() + bar.get_height() / 2, str(int(w)), va="center", ha="left", color=NAVY_INK, fontsize=7.5, fontweight="bold")
    for bar in b1:
        w = bar.get_width()
        if w > 0:
            ax3.text(w + 0.12, bar.get_y() + bar.get_height() / 2, str(int(w)), va="center", ha="left", color=EMERALD_ACCENT, fontsize=7.5, fontweight="bold")

    plt.tight_layout(pad=1.5)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", facecolor="#FFFFFF")
    plt.close(fig)
    buf.seek(0)
    return buf


def _draw_page_chrome(canvas, doc):
    canvas.saveState()
    w, h = A4

    canvas.setFillColor(colors.white)
    canvas.rect(0, 0, w, h, fill=1, stroke=0)

    canvas.setFillColor(colors.HexColor(NAVY_INK))
    canvas.rect(0, h - 5, w, 5, fill=1, stroke=0)

    canvas.setStrokeColor(colors.HexColor(BORDER_LIGHT))
    canvas.setLineWidth(0.75)
    canvas.line(36, 34, w - 36, 34)

    canvas.setFont(FONT_SERIF, 8.5)
    canvas.setFillColor(colors.HexColor(MUTED_INK))
    canvas.drawString(
        36,
        20,
        "All Rights Reserved (c) 2026 VigilChain | Muhammad Arslan, Hadia Azhar, Khudeejah Noor",
    )
    canvas.drawRightString(w - 36, 20, f"Page {doc.page}")
    canvas.restoreState()


def _format_cell_text(text_value: str, digest_value: str, cell_style: ParagraphStyle) -> Paragraph:
    safe_path = html.escape(text_value)
    wrappable_path = safe_path.replace("\\", "\\<wbr/>").replace("/", "/<wbr/>")
    safe_digest = html.escape(digest_value)
    markup = (
        f"<b>{wrappable_path}</b><br/>"
        f"<font color='{MUTED_INK}' size='7.8'>SHA-256: {safe_digest}</font>"
    )
    return Paragraph(markup, cell_style)


def generate_forensic_pdf(protected_folder: str | None = None) -> io.BytesIO:
    data = _fetch_telemetry_data()
    now_str = data["now"].strftime("%B %d, %Y  |  %I:%M:%S %p")
    audit_valid = data["audit_status"].get("valid", False)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=36,
        rightMargin=36,
        topMargin=32,
        bottomMargin=46,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "VCTimesTitle",
        parent=styles["Heading1"],
        fontName=FONT_SERIF_BOLD,
        fontSize=18,
        textColor=colors.HexColor(NAVY_INK),
        spaceAfter=2,
    )
    meta_style = ParagraphStyle(
        "VCTimesMeta",
        parent=styles["Normal"],
        fontName=FONT_SERIF,
        fontSize=9.5,
        textColor=colors.HexColor(SLATE_INK),
        leading=13,
    )
    sec_style = ParagraphStyle(
        "VCTimesSec",
        parent=styles["Heading2"],
        fontName=FONT_SERIF_BOLD,
        fontSize=12,
        textColor=colors.HexColor(NAVY_INK),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "VCTimesBody",
        parent=styles["Normal"],
        fontName=FONT_SERIF,
        fontSize=9.5,
        textColor=colors.HexColor(SLATE_INK),
        leading=13,
    )
    cell_style = ParagraphStyle(
        "VCTimesTableCell",
        parent=styles["Normal"],
        fontName=FONT_SERIF,
        fontSize=8.4,
        textColor=colors.HexColor(NAVY_INK),
        leading=11,
        wordWrap="CJK",
    )

    story = []

    # Header Block with Shield-V Logo
    logo_img = Image(_build_shield_v_logo(), width=0.62 * inch, height=0.62 * inch)
    safe_folder = html.escape(protected_folder or "Not Currently Selected")
    header_text = [
        Paragraph("VIGILCHAIN FILE INTEGRITY REPORT", title_style),
        Paragraph(
            f"Generated: {now_str}<br/>Monitored Folder: {safe_folder}",
            meta_style,
        ),
    ]
    header_table = Table([[logo_img, header_text]], colWidths=[0.78 * inch, 6.42 * inch])
    header_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LINEBELOW", (0, 0), (-1, -1), 1.2, colors.HexColor(NAVY_INK)),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(header_table)
    story.append(Spacer(1, 10))

    # Executive Summary Cards (Including Last 1 Hr Live Count)
    summary_rows = [
        [
            "Protected Files",
            "Last 1 Hour (Live)",
            "Last 12 Hours",
            "Last 7 Days",
            "Audit Chain",
        ],
        [
            str(data["baseline_count"]),
            str(len(data["events_1h"])),
            str(len(data["events_12h"])),
            str(len(data["events_7d"])),
            "Verified" if audit_valid else "Tamper Alert",
        ],
    ]
    summary_table = Table(summary_rows, colWidths=[1.44 * inch] * 5)
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(SOFT_PANEL)),
                ("BACKGROUND", (0, 1), (-1, 1), colors.white),
                ("BOX", (0, 0), (-1, -1), 0.9, colors.HexColor(BORDER_LIGHT)),
                ("INNERGRID", (0, 0), (-1, -1), 0.6, colors.HexColor(BORDER_LIGHT)),
                ("FONTNAME", (0, 0), (-1, 0), FONT_SERIF_BOLD),
                ("FONTSIZE", (0, 0), (-1, 0), 8.8),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor(MUTED_INK)),
                ("FONTNAME", (0, 1), (-1, 1), FONT_SERIF_BOLD),
                ("FONTSIZE", (0, 1), (-1, 1), 12.5),
                ("TEXTCOLOR", (0, 1), (3, 1), colors.HexColor(NAVY_INK)),
                (
                    "TEXTCOLOR",
                    (4, 1),
                    (4, 1),
                    colors.HexColor(EMERALD_ACCENT if audit_valid else RED_ACCENT),
                ),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 10))

    # Graphs & Severity Scale
    story.append(Paragraph("1. Activity Graphs & Severity Scale (7-Day, 12-Hr & 1-Hr)", sec_style))
    story.append(Image(_build_charts_image(data), width=7.2 * inch, height=3.0 * inch))

    # Severity Breakdown & Classification Criteria
    story.append(Paragraph("2. Severity Breakdown & Policy Criteria", sec_style))
    sev_matrix = [
        ["Severity Level", "Last 1 Hour", "Last 7 Days", "Trigger Criteria"],
    ]
    criteria_map = {
        "Critical": "Any file deleted/removed or canary/decoy trap triggered.",
        "High": "Multiple files (2+) modified across tracked folder events.",
        "Medium": "Single file modified, renamed, or moved.",
        "Low": "Harmless / non-destructive action such as normal file creation.",
    }
    for sev in SEVERITY_ORDER:
        c1h = sum(1 for e in data["events_1h"] if e.get("severity") == sev)
        c7d = sum(1 for e in data["events_7d"] if e.get("severity") == sev)
        sev_matrix.append([sev, str(c1h), str(c7d), criteria_map[sev]])

    sev_table = Table(
        sev_matrix,
        colWidths=[1.05 * inch, 0.95 * inch, 0.95 * inch, 4.25 * inch],
        repeatRows=1,
    )
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(SOFT_PANEL)),
                ("FONTNAME", (0, 0), (-1, 0), FONT_SERIF_BOLD),
                ("FONTSIZE", (0, 0), (-1, 0), 8.8),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor(NAVY_INK)),
                ("FONTNAME", (0, 1), (-1, -1), FONT_SERIF),
                ("FONTSIZE", (0, 1), (-1, -1), 8.5),
                ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor(SLATE_INK)),
                ("ALIGN", (1, 0), (2, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor(BORDER_LIGHT)),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sev_table)

    # Recent Changes Report (Last 1 Hour + Last 12 Hours)
    recent_pool = data["events_12h"] if data["events_12h"] else data["all_events"][:15]
    story.append(
        Paragraph(
            f"3. Recent File Changes ({len(data['events_1h'])} in Last 1 Hr · {len(data['events_12h'])} in Last 12 Hrs)",
            sec_style,
        )
    )
    if not recent_pool:
        story.append(
            Paragraph("No recent file changes recorded yet.", body_style)
        )
    else:
        t_recent_data = [["ID", "Date & Time", "Action", "Severity", "File & SHA-256 Digest"]]
        for ev in recent_pool[:25]:
            digest = (ev.get("current_hash") or "Deleted / No Digest")[:28]
            t_recent_data.append(
                [
                    f"#{ev['id']}",
                    ev.get("created_at", ""),
                    str(ev.get("event_type", "")).capitalize(),
                    str(ev.get("severity", "")).capitalize(),
                    _format_cell_text(Path(ev["file_path"]).name, digest, cell_style),
                ]
            )
        t_recent = Table(
            t_recent_data,
            colWidths=[0.45 * inch, 1.35 * inch, 0.78 * inch, 0.78 * inch, 3.84 * inch],
            repeatRows=1,
        )
        t_recent.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(SOFT_PANEL)),
                    ("FONTNAME", (0, 0), (-1, 0), FONT_SERIF_BOLD),
                    ("FONTSIZE", (0, 0), (-1, 0), 9),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor(NAVY_INK)),
                    ("FONTNAME", (0, 1), (-1, -1), FONT_SERIF),
                    ("FONTSIZE", (0, 1), (-1, -1), 8.5),
                    ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor(SLATE_INK)),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor(BORDER_LIGHT)),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(t_recent)

    # Weekly Activity Report (Last 7 Days)
    story.append(
        Paragraph(
            f"4. Weekly Activity Report: Last 7 Days ({len(data['events_7d'])} Events)",
            sec_style,
        )
    )
    if not data["events_7d"]:
        story.append(
            Paragraph("No file changes recorded during the past 7 days.", body_style)
        )
    else:
        t7_data = [["ID", "Date & Time", "Action", "Severity", "File Path & SHA-256 Digest"]]
        for ev in data["events_7d"][:35]:
            digest = (ev.get("current_hash") or "Deleted / No Digest")[:28]
            t7_data.append(
                [
                    f"#{ev['id']}",
                    ev.get("created_at", ""),
                    str(ev.get("event_type", "")).capitalize(),
                    str(ev.get("severity", "")).capitalize(),
                    _format_cell_text(ev["file_path"], digest, cell_style),
                ]
            )
        t7 = Table(
            t7_data,
            colWidths=[0.45 * inch, 1.35 * inch, 0.78 * inch, 0.78 * inch, 3.84 * inch],
            repeatRows=1,
        )
        t7.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(SOFT_PANEL)),
                    ("FONTNAME", (0, 0), (-1, 0), FONT_SERIF_BOLD),
                    ("FONTSIZE", (0, 0), (-1, 0), 9),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor(NAVY_INK)),
                    ("FONTNAME", (0, 1), (-1, -1), FONT_SERIF),
                    ("FONTSIZE", (0, 1), (-1, -1), 8.2),
                    ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor(SLATE_INK)),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor(BORDER_LIGHT)),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(t7)

    doc.build(story, onFirstPage=_draw_page_chrome, onLaterPages=_draw_page_chrome)
    buffer.seek(0)
    return buffer