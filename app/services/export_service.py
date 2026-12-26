"""Executive-grade Excel (.xlsx) and PDF (.pdf) audit report export service."""

from __future__ import annotations

import io
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple

import pandas as pd
from fpdf import FPDF
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from app.schemas.audit_schemas import ControlAuditResult, SecurityAuditReport

logger = logging.getLogger("securaudit.services.export")

SEVERITY_ORDER: Dict[str, int] = {
    "CRITIQUE": 0,
    "ELEVE": 1,
    "MOYEN": 2,
    "FAIBLE": 3,
}

STATUS_LABELS: Dict[str, str] = {
    "CONFORME": "Conforme",
    "PARTIEL": "Partiel",
    "NON_CONFORME": "Non conforme",
    "ABSENT": "Absent",
}

SEVERITY_SLA: Dict[str, str] = {
    "CRITIQUE": "J+15 (Immédiat)",
    "ELEVE": "J+30 (Court terme)",
    "MOYEN": "J+60 (Moyen terme)",
    "FAIBLE": "J+90 (Amélioration continue)",
}

STATUS_HEX_FILLS: Dict[str, Tuple[str, str]] = {
    "CONFORME": ("DCFCE7", "166534"),
    "PARTIEL": ("FEF3C7", "92400E"),
    "NON_CONFORME": ("FEE2E2", "991B1B"),
    "ABSENT": ("F1F5F9", "475569"),
}

SEVERITY_HEX_FILLS: Dict[str, Tuple[str, str]] = {
    "CRITIQUE": ("FECACA", "7F1D1D"),
    "ELEVE": ("FFEDD5", "9A3412"),
    "MOYEN": ("FEF9C3", "854D0E"),
    "FAIBLE": ("E0F2FE", "075985"),
}

STATUS_RGB: Dict[str, Tuple[int, int, int]] = {
    "CONFORME": (22, 163, 74),
    "PARTIEL": (217, 119, 6),
    "NON_CONFORME": (220, 38, 38),
    "ABSENT": (100, 116, 139),
}

SEVERITY_RGB: Dict[str, Tuple[int, int, int]] = {
    "CRITIQUE": (185, 28, 28),
    "ELEVE": (234, 88, 12),
    "MOYEN": (202, 138, 4),
    "FAIBLE": (2, 132, 199),
}


def _maturity_band(score: int) -> str:
    """Translate numeric maturity score (0-100) into an executive rating label."""
    if score >= 85:
        return "Avancé / Maîtrisé"
    if score >= 65:
        return "Intermédiaire / En progression"
    if score >= 40:
        return "Insuffisant / Risque élevé"
    return "Critique / Non maîtrisé"


def _compute_kpis(results: List[ControlAuditResult]) -> Dict[str, int]:
    """Aggregate compliance and severity KPI counts."""
    return {
        "total": len(results),
        "conforme": sum(1 for r in results if r.status == "CONFORME"),
        "partiel": sum(1 for r in results if r.status == "PARTIEL"),
        "non_conforme": sum(1 for r in results if r.status == "NON_CONFORME"),
        "absent": sum(1 for r in results if r.status == "ABSENT"),
        "critique": sum(
            1
            for r in results
            if r.severity == "CRITIQUE" and r.status != "CONFORME"
        ),
        "eleve": sum(
            1 for r in results if r.severity == "ELEVE" and r.status != "CONFORME"
        ),
        "moyen": sum(
            1 for r in results if r.severity == "MOYEN" and r.status != "CONFORME"
        ),
        "faible": sum(
            1 for r in results if r.severity == "FAIBLE" and r.status != "CONFORME"
        ),
    }


def _sanitize_latin1(text: str) -> str:
    """Convert non-Latin-1 punctuation so core PDF fonts render French text cleanly without errors."""
    replacements = {
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2013": "-",
        "\u2014": "-",
        "\u2026": "...",
        "\u2022": "-",
        "\u0153": "oe",
        "\u0152": "OE",
        "\u20ac": "EUR",
        "\u00a0": " ",
        "\u202f": " ",
        "\t": "    ",
    }
    sanitized = str(text or "")
    for src, dst in replacements.items():
        sanitized = sanitized.replace(src, dst)
    # Strip any remaining non-Latin-1 glyphs safely (e.g., emojis).
    return sanitized.encode("latin-1", errors="replace").decode("latin-1")


# ---------------------------------------------------------------------------
# EXCEL EXPORT (pandas + openpyxl, multi-sheet executive workbook)
# ---------------------------------------------------------------------------


def generate_excel_report(report: SecurityAuditReport) -> bytes:
    """Generate a styled multi-tab Excel (.xlsx) compliance audit report in memory."""
    kpis = _compute_kpis(report.audit_results)
    generated_at = datetime.now().strftime("%d/%m/%Y %H:%M")

    # Sheet 2 DataFrame: Full Audit Results
    detail_rows = [
        {
            "Norme": r.standard,
            "ID Contrôle": r.control_id,
            "Intitulé du Contrôle": r.control_title,
            "Statut": r.status,
            "Sévérité": r.severity,
            "Page": r.page_number if r.page_number > 0 else "N/A",
            "Preuve dans le Document": r.company_evidence,
            "Analyse d'Écart (Gap Analysis)": r.gap_analysis,
            "Clause Corrective Recommandée": r.remediation_suggestion,
        }
        for r in report.audit_results
    ]
    df_details = pd.DataFrame(detail_rows)

    # Sheet 3 DataFrame: Prioritized Remediation Plan (non-compliant / partial / absent)
    non_compliant = sorted(
        [r for r in report.audit_results if r.status != "CONFORME"],
        key=lambda item: (
            SEVERITY_ORDER.get(item.severity, 99),
            0 if item.status == "NON_CONFORME" else (1 if item.status == "ABSENT" else 2),
            item.control_id,
        ),
    )
    remediation_rows = [
        {
            "Priorité": f"P{idx}",
            "ID Contrôle": r.control_id,
            "Intitulé": r.control_title,
            "Statut Actuel": r.status,
            "Sévérité": r.severity,
            "Échéance Recommandée": SEVERITY_SLA.get(r.severity, "J+60"),
            "Page Source": r.page_number if r.page_number > 0 else "Absent",
            "Écart Constaté": r.gap_analysis,
            "Clause Corrective Prête à Intégrer": r.remediation_suggestion,
            "Responsable Suggéré": "RSSI / DPO",
            "Avancement": "À planifier",
        }
        for idx, r in enumerate(non_compliant, start=1)
    ]
    df_remediation = pd.DataFrame(remediation_rows)

    buffer = io.BytesIO()
    with pd.ExcelWriter(buffer, engine="openpyxl") as writer:
        # Create Sheet 1 manually for clean executive layout
        wb = writer.book
        ws_summary = wb.create_sheet(title="Synthèse Exécutive", index=0)

        # Write Sheet 2 & Sheet 3 via pandas
        df_details.to_excel(writer, sheet_name="Détail Audit & Écarts", index=False)
        if not df_remediation.empty:
            df_remediation.to_excel(writer, sheet_name="Plan de Remédiation", index=False)
        else:
            pd.DataFrame(
                [{"Message": "Aucun écart détecté : tous les contrôles sont conformes."}]
            ).to_excel(writer, sheet_name="Plan de Remédiation", index=False)

        # Common styles
        navy_fill = PatternFill("solid", fgColor="0F172A")
        teal_fill = PatternFill("solid", fgColor="0D9488")
        slate_light = PatternFill("solid", fgColor="F8FAFC")
        border_thin = Border(
            left=Side(style="thin", color="CBD5E1"),
            right=Side(style="thin", color="CBD5E1"),
            top=Side(style="thin", color="CBD5E1"),
            bottom=Side(style="thin", color="CBD5E1"),
        )
        header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
        section_font = Font(name="Calibri", size=12, bold=True, color="0F172A")
        body_font = Font(name="Calibri", size=10, color="1E293B")
        bold_font = Font(name="Calibri", size=10, bold=True, color="0F172A")

        # ---- Style Sheet 1: Synthèse Exécutive ----
        ws_summary.views.sheetView[0].showGridLines = True
        ws_summary.merge_cells("A1:F1")
        ws_summary["A1"] = "SecurAudit AI — Rapport d'Audit de Conformité Cybersécurité & Vie Privée"
        ws_summary["A1"].font = Font(name="Calibri", size=16, bold=True, color="FFFFFF")
        ws_summary["A1"].fill = navy_fill
        ws_summary["A1"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
        ws_summary.row_dimensions[1].height = 36

        ws_summary.merge_cells("A2:F2")
        ws_summary["A2"] = (
            f"Document audité : {report.document_name}  |  Référentiel : {report.target_standard}  |  Généré le : {generated_at}"
        )
        ws_summary["A2"].font = Font(name="Calibri", size=10, italic=True, color="FFFFFF")
        ws_summary["A2"].fill = teal_fill
        ws_summary["A2"].alignment = Alignment(horizontal="left", vertical="center", indent=1)
        ws_summary.row_dimensions[2].height = 22

        # Metadata & KPI block
        ws_summary["A4"] = "INDICATEURS CLÉS DE CONFORMITÉ"
        ws_summary["A4"].font = section_font

        kpi_rows = [
            ("Score de maturité global", f"{report.maturity_score} / 100 ({_maturity_band(report.maturity_score)})"),
            ("Total des contrôles évalués", kpis["total"]),
            ("Contrôles conformes", kpis["conforme"]),
            ("Contrôles partiellement conformes", kpis["partiel"]),
            ("Contrôles non conformes", kpis["non_conforme"]),
            ("Contrôles absents du document", kpis["absent"]),
            ("Écarts de sévérité CRITIQUE", kpis["critique"]),
            ("Écarts de sévérité ÉLEVÉE", kpis["eleve"]),
            ("Écarts de sévérité MOYENNE", kpis["moyen"]),
            ("Écarts de sévérité FAIBLE", kpis["faible"]),
        ]
        for offset, (label, value) in enumerate(kpi_rows, start=5):
            ws_summary.merge_cells(start_row=offset, start_column=1, end_row=offset, end_column=2)
            ws_summary.merge_cells(start_row=offset, start_column=3, end_row=offset, end_column=6)
            lbl_cell = ws_summary.cell(row=offset, column=1, value=label)
            val_cell = ws_summary.cell(row=offset, column=3, value=value)
            lbl_cell.font = bold_font
            lbl_cell.fill = slate_light
            val_cell.font = Font(
                name="Calibri",
                size=11 if offset == 5 else 10,
                bold=(offset in (5, 11)),
                color="991B1B" if (offset == 11 and kpis["critique"] > 0) else "0F172A",
            )
            val_cell.alignment = Alignment(horizontal="left", vertical="center")
            for col_i in range(1, 7):
                ws_summary.cell(row=offset, column=col_i).border = border_thin
            ws_summary.row_dimensions[offset].height = 21

        # Executive Summary Narrative
        summary_title_row = 17
        ws_summary[f"A{summary_title_row}"] = "SYNTHÈSE EXÉCUTIVE & RECOMMANDATIONS STRATÉGIQUES"
        ws_summary[f"A{summary_title_row}"].font = section_font

        summary_body_row = 18
        ws_summary.merge_cells(
            start_row=summary_body_row,
            start_column=1,
            end_row=summary_body_row,
            end_column=6,
        )
        summary_cell = ws_summary.cell(
            row=summary_body_row, column=1, value=report.executive_summary
        )
        summary_cell.font = body_font
        summary_cell.alignment = Alignment(
            horizontal="left", vertical="top", wrap_text=True
        )
        summary_cell.fill = slate_light
        for col_i in range(1, 7):
            ws_summary.cell(row=summary_body_row, column=col_i).border = border_thin
        estimated_lines = max(8, report.executive_summary.count("\n") + len(report.executive_summary) // 105 + 4)
        ws_summary.row_dimensions[summary_body_row].height = min(420, estimated_lines * 15)

        for col_idx, width in enumerate([22, 22, 22, 18, 18, 22], start=1):
            ws_summary.column_dimensions[get_column_letter(col_idx)].width = width

        # ---- Style Sheet 2: Détail Audit & Écarts ----
        ws_details = writer.sheets["Détail Audit & Écarts"]
        ws_details.freeze_panes = "A2"
        ws_details.auto_filter.ref = ws_details.dimensions
        detail_widths = [13, 18, 30, 16, 13, 9, 40, 46, 50]
        for col_idx, width in enumerate(detail_widths, start=1):
            ws_details.column_dimensions[get_column_letter(col_idx)].width = width

        ws_details.row_dimensions[1].height = 28
        for cell in ws_details[1]:
            cell.font = header_font
            cell.fill = navy_fill
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = border_thin

        for row_idx in range(2, ws_details.max_row + 1):
            ws_details.row_dimensions[row_idx].height = 78
            for col_idx in range(1, ws_details.max_column + 1):
                cell = ws_details.cell(row=row_idx, column=col_idx)
                cell.font = body_font
                cell.border = border_thin
                cell.alignment = Alignment(
                    horizontal="center" if col_idx in (1, 2, 4, 5, 6) else "left",
                    vertical="top",
                    wrap_text=True,
                )
                if col_idx == 4 and str(cell.value) in STATUS_HEX_FILLS:
                    bg, fg = STATUS_HEX_FILLS[str(cell.value)]
                    cell.fill = PatternFill("solid", fgColor=bg)
                    cell.font = Font(name="Calibri", size=10, bold=True, color=fg)
                elif col_idx == 5 and str(cell.value) in SEVERITY_HEX_FILLS:
                    bg, fg = SEVERITY_HEX_FILLS[str(cell.value)]
                    cell.fill = PatternFill("solid", fgColor=bg)
                    cell.font = Font(name="Calibri", size=10, bold=True, color=fg)

        # ---- Style Sheet 3: Plan de Remédiation ----
        ws_rem = writer.sheets["Plan de Remédiation"]
        ws_rem.freeze_panes = "A2"
        ws_rem.auto_filter.ref = ws_rem.dimensions
        rem_widths = [10, 18, 28, 16, 13, 22, 11, 44, 50, 18, 15]
        for col_idx in range(1, ws_rem.max_column + 1):
            width = rem_widths[col_idx - 1] if col_idx - 1 < len(rem_widths) else 24
            ws_rem.column_dimensions[get_column_letter(col_idx)].width = width

        ws_rem.row_dimensions[1].height = 28
        for cell in ws_rem[1]:
            cell.font = header_font
            cell.fill = teal_fill
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
            cell.border = border_thin

        for row_idx in range(2, ws_rem.max_row + 1):
            ws_rem.row_dimensions[row_idx].height = 76
            for col_idx in range(1, ws_rem.max_column + 1):
                cell = ws_rem.cell(row=row_idx, column=col_idx)
                cell.font = body_font
                cell.border = border_thin
                cell.alignment = Alignment(
                    horizontal="center" if col_idx in (1, 2, 4, 5, 6, 7, 10, 11) else "left",
                    vertical="top",
                    wrap_text=True,
                )
                if col_idx == 5 and str(cell.value) in SEVERITY_HEX_FILLS:
                    bg, fg = SEVERITY_HEX_FILLS[str(cell.value)]
                    cell.fill = PatternFill("solid", fgColor=bg)
                    cell.font = Font(name="Calibri", size=10, bold=True, color=fg)

    buffer.seek(0)
    logger.info("Rapport Excel généré (%d octets).", buffer.getbuffer().nbytes)
    return buffer.getvalue()


def save_excel_report(report: SecurityAuditReport, output_path: str | Path) -> Path:
    """Write the generated Excel report to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(generate_excel_report(report))
    return path


# ---------------------------------------------------------------------------
# PDF EXPORT (fpdf2, structured corporate audit report)
# ---------------------------------------------------------------------------


class _SecurAuditPDF(FPDF):
    """Custom FPDF subclass with corporate header and footer."""

    def __init__(self, document_name: str, target_standard: str) -> None:
        super().__init__(orientation="P", unit="mm", format="A4")
        self.document_name = _sanitize_latin1(document_name)
        self.target_standard = _sanitize_latin1(target_standard)
        self.set_auto_page_break(auto=True, margin=18)
        self.alias_nb_pages()

    def header(self) -> None:
        if self.page_no() == 1:
            return
        self.set_font("Helvetica", "B", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            6,
            _sanitize_latin1(
                f"SecurAudit AI  |  Audit {self.target_standard}  |  {self.document_name}"
            ),
            align="L",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        self.set_draw_color(203, 213, 225)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(4)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_draw_color(203, 213, 225)
        self.line(10, self.get_y(), 200, self.get_y())
        self.ln(2)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            130,
            5,
            _sanitize_latin1("Confidentiel - Généré automatiquement par SecurAudit AI"),
            align="L",
        )
        self.cell(
            0,
            5,
            f"Page {self.page_no()} / {{nb}}",
            align="R",
        )


def generate_pdf_report(report: SecurityAuditReport) -> bytes:
    """Generate a clean, structured PDF (.pdf) compliance audit report in memory."""
    kpis = _compute_kpis(report.audit_results)
    generated_at = datetime.now().strftime("%d/%m/%Y à %H:%M")

    pdf = _SecurAuditPDF(
        document_name=report.document_name,
        target_standard=report.target_standard,
    )
    pdf.add_page()

    # ---- Top Banner ----
    pdf.set_fill_color(15, 23, 42)  # Deep Navy
    pdf.rect(0, 0, 210, 42, style="F")
    pdf.set_fill_color(13, 148, 136)  # Teal accent strip
    pdf.rect(0, 42, 210, 2.5, style="F")

    pdf.set_xy(12, 10)
    pdf.set_font("Helvetica", "B", 19)
    pdf.set_text_color(255, 255, 255)
    pdf.cell(0, 9, _sanitize_latin1("SECURAUDIT AI"), new_x="LMARGIN", new_y="NEXT")

    pdf.set_x(12)
    pdf.set_font("Helvetica", "", 11)
    pdf.set_text_color(203, 213, 225)
    pdf.cell(
        0,
        7,
        _sanitize_latin1(
            "Rapport d'Audit de Conformité Cybersécurité & Protection des Données"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.set_x(12)
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(148, 163, 184)
    pdf.cell(
        0,
        6,
        _sanitize_latin1(
            f"Document : {report.document_name}  |  Référentiel : {report.target_standard}  |  Date : {generated_at}"
        ),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    pdf.set_y(50)

    # ---- KPI Cards Row ----
    card_w = 45.0
    card_h = 22.0
    gap = 3.3
    start_x = 10.0
    start_y = pdf.get_y()

    score_color = (
        (22, 163, 74)
        if report.maturity_score >= 75
        else ((217, 119, 6) if report.maturity_score >= 45 else (220, 38, 38))
    )
    cards = [
        ("SCORE DE MATURITÉ", f"{report.maturity_score}%", _maturity_band(report.maturity_score), score_color),
        ("CONTRÔLES CONFORMES", f"{kpis['conforme']} / {kpis['total']}", f"{kpis['partiel']} partiel(s)", (22, 163, 74)),
        ("NON-CONFORMES / ABSENTS", f"{kpis['non_conforme'] + kpis['absent']}", f"{kpis['non_conforme']} NC, {kpis['absent']} absent(s)", (220, 38, 38)),
        ("FAILLES CRITIQUES", f"{kpis['critique']}", f"{kpis['eleve']} risque(s) élevé(s)", (185, 28, 28) if kpis["critique"] > 0 else (22, 163, 74)),
    ]

    for idx, (label, big_val, sub, accent_rgb) in enumerate(cards):
        cx = start_x + idx * (card_w + gap)
        pdf.set_fill_color(248, 250, 252)
        pdf.set_draw_color(226, 232, 240)
        pdf.rect(cx, start_y, card_w, card_h, style="DF")
        pdf.set_fill_color(*accent_rgb)
        pdf.rect(cx, start_y, card_w, 2.0, style="F")

        pdf.set_xy(cx + 2, start_y + 3.5)
        pdf.set_font("Helvetica", "B", 6.5)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(card_w - 4, 4, _sanitize_latin1(label), align="C")

        pdf.set_xy(cx + 2, start_y + 8.5)
        pdf.set_font("Helvetica", "B", 14)
        pdf.set_text_color(*accent_rgb)
        pdf.cell(card_w - 4, 7, _sanitize_latin1(big_val), align="C")

        pdf.set_xy(cx + 2, start_y + 16)
        pdf.set_font("Helvetica", "", 6.8)
        pdf.set_text_color(71, 85, 105)
        pdf.cell(card_w - 4, 4, _sanitize_latin1(sub), align="C")

    pdf.set_y(start_y + card_h + 7)

    # ---- Executive Summary ----
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0,
        8,
        _sanitize_latin1("1. Synthèse Exécutive"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_draw_color(13, 148, 136)
    pdf.line(10, pdf.get_y(), 70, pdf.get_y())
    pdf.ln(3)

    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(0, 5.2, _sanitize_latin1(report.executive_summary))
    pdf.ln(5)

    # ---- Overview Matrix Table ----
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0,
        8,
        _sanitize_latin1("2. Vue Synthétique des Contrôles Audités"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_draw_color(13, 148, 136)
    pdf.line(10, pdf.get_y(), 95, pdf.get_y())
    pdf.ln(3)

    col_widths = [30, 82, 32, 26, 20]
    headers = ["ID Contrôle", "Intitulé", "Statut", "Sévérité", "Page"]
    pdf.set_fill_color(15, 23, 42)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 8.5)
    for w, title in zip(col_widths, headers):
        pdf.cell(w, 7.5, _sanitize_latin1(title), border=1, align="C", fill=True)
    pdf.ln()

    pdf.set_font("Helvetica", "", 8)
    for row_i, item in enumerate(report.audit_results):
        if pdf.get_y() > 265:
            pdf.add_page()
            pdf.set_fill_color(15, 23, 42)
            pdf.set_text_color(255, 255, 255)
            pdf.set_font("Helvetica", "B", 8.5)
            for w, title in zip(col_widths, headers):
                pdf.cell(w, 7.5, _sanitize_latin1(title), border=1, align="C", fill=True)
            pdf.ln()
            pdf.set_font("Helvetica", "", 8)

        bg = (248, 250, 252) if row_i % 2 == 0 else (255, 255, 255)
        pdf.set_fill_color(*bg)
        pdf.set_draw_color(226, 232, 240)

        title_short = item.control_title if len(item.control_title) <= 48 else item.control_title[:45] + "..."
        page_label = str(item.page_number) if item.page_number > 0 else "N/A"

        pdf.set_text_color(15, 23, 42)
        pdf.cell(col_widths[0], 7, _sanitize_latin1(item.control_id), border=1, align="L", fill=True)
        pdf.cell(col_widths[1], 7, _sanitize_latin1(title_short), border=1, align="L", fill=True)

        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(*STATUS_RGB.get(item.status, (15, 23, 42)))
        pdf.cell(col_widths[2], 7, _sanitize_latin1(item.status), border=1, align="C", fill=True)

        pdf.set_text_color(*SEVERITY_RGB.get(item.severity, (15, 23, 42)))
        pdf.cell(col_widths[3], 7, _sanitize_latin1(item.severity), border=1, align="C", fill=True)

        pdf.set_font("Helvetica", "", 8)
        pdf.set_text_color(51, 65, 85)
        pdf.cell(col_widths[4], 7, _sanitize_latin1(page_label), border=1, align="C", fill=True)
        pdf.ln()

    # ---- Detailed Findings & Remediation Clauses ----
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0,
        8,
        _sanitize_latin1("3. Analyse Détaillée des Écarts et Clauses de Remédiation"),
        new_x="LMARGIN",
        new_y="NEXT",
    )
    pdf.set_draw_color(13, 148, 136)
    pdf.line(10, pdf.get_y(), 130, pdf.get_y())
    pdf.ln(4)

    ordered_results = sorted(
        report.audit_results,
        key=lambda r: (
            0 if r.status != "CONFORME" else 1,
            SEVERITY_ORDER.get(r.severity, 99),
            r.control_id,
        ),
    )

    for item in ordered_results:
        if pdf.get_y() > 225:
            pdf.add_page()

        # Control Header Bar
        pdf.set_fill_color(241, 245, 249)
        pdf.set_draw_color(203, 213, 225)
        header_y = pdf.get_y()
        pdf.rect(10, header_y, 190, 8.5, style="DF")

        accent_rgb = STATUS_RGB.get(item.status, (15, 23, 42))
        pdf.set_fill_color(*accent_rgb)
        pdf.rect(10, header_y, 2.5, 8.5, style="F")

        pdf.set_xy(14, header_y + 1.5)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.set_text_color(15, 23, 42)
        title_line = f"{item.control_id} — {item.control_title}"
        pdf.cell(122, 5.5, _sanitize_latin1(title_line[:72]), align="L")

        pdf.set_font("Helvetica", "B", 8)
        pdf.set_text_color(*accent_rgb)
        badge = f"{item.status} | {item.severity}"
        pdf.cell(62, 5.5, _sanitize_latin1(badge), align="R")

        pdf.set_y(header_y + 10.5)

        # Evidence
        page_str = f"Page {item.page_number}" if item.page_number > 0 else "Non référencé dans le document"
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(51, 65, 85)
        pdf.cell(0, 5, _sanitize_latin1(f"Extrait constaté ({page_str}) :"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "I", 8.5)
        pdf.set_text_color(71, 85, 105)
        pdf.multi_cell(0, 4.6, _sanitize_latin1(f'"{item.company_evidence}"'))
        pdf.ln(1.5)

        # Gap Analysis
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(51, 65, 85)
        pdf.cell(0, 5, _sanitize_latin1("Analyse d'écart (Gap Analysis) :"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(30, 41, 59)
        pdf.multi_cell(0, 4.8, _sanitize_latin1(item.gap_analysis))
        pdf.ln(1.5)

        # Remediation Clause
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.set_text_color(13, 148, 136)
        pdf.cell(
            0,
            5,
            _sanitize_latin1("Clause corrective recommandée :"),
            new_x="LMARGIN",
            new_y="NEXT",
        )
        pdf.set_font("Helvetica", "", 8.8)
        pdf.set_text_color(15, 23, 42)
        pdf.set_fill_color(240, 253, 250)
        pdf.multi_cell(0, 4.8, _sanitize_latin1(item.remediation_suggestion), fill=True)
        pdf.ln(5)

    pdf_output = bytes(pdf.output())
    logger.info("Rapport PDF généré (%d octets).", len(pdf_output))
    return pdf_output


def save_pdf_report(report: SecurityAuditReport, output_path: str | Path) -> Path:
    """Write the generated PDF report to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(generate_pdf_report(report))
    return path
