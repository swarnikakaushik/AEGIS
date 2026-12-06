"""PDF Security Report Generator for AEGIS.

Generates downloadable executive security reports using `fpdf2` containing:
- AEGIS branding ("Personal Digital Safety Intelligence") and assessment date
- Overall Safety Score, Risk Tier, and Assessment Coverage
- Module-wise results breakdown
- Identified findings and risk classifications
- Prioritized recommendations
- Assessment limitations and scope disclosures
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fpdf import FPDF
from fpdf.enums import XPos, YPos


def _pdf_safe(text: Any) -> str:
    """Normalize text for built-in PDF Helvetica/Core fonts (Latin-1 safe)."""
    if text is None:
        return ""
    s = str(text)
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2022": "*",
        "\u2265": ">=",
        "\u2264": "<=",
        "\u2192": "->",
    }
    for src, dst in replacements.items():
        s = s.replace(src, dst)
    return s.encode("latin-1", errors="replace").decode("latin-1")


class AegisReportPDF(FPDF):
    """Custom FPDF layout with AEGIS branding and page-numbered footer."""

    def __init__(self, generated_at: str):
        super().__init__()
        self.generated_at = generated_at
        self.set_margins(14, 14, 14)
        self.set_auto_page_break(auto=True, margin=18)

    def header(self) -> None:
        if self.page_no() == 1:
            self.set_fill_color(8, 13, 26)
            self.rect(0, 0, 210, 34, style="F")
            self.set_fill_color(6, 182, 212)
            self.rect(0, 34, 210, 1.5, style="F")

            self.set_xy(14, 8)
            self.set_font("Helvetica", "B", 18)
            self.set_text_color(248, 250, 252)
            self.cell(
                0,
                8,
                "AEGIS | Security Assessment Report",
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT
            )

            self.set_x(14)
            self.set_font("Helvetica", "", 10)
            self.set_text_color(56, 189, 248)
            self.cell(
                0,
                6,
                _pdf_safe(f"Personal Digital Safety Intelligence  |  Generated: {self.generated_at}"),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT
            )
            self.ln(10)
        else:
            self.set_font("Helvetica", "B", 9)
            self.set_text_color(100, 116, 139)
            self.cell(
                0,
                8,
                _pdf_safe(f"AEGIS Security Report  |  {self.generated_at}"),
                align="R",
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT
            )
            self.set_draw_color(226, 232, 240)
            self.line(14, self.get_y(), 196, self.get_y())
            self.ln(4)

    def footer(self) -> None:
        self.set_y(-13)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            8,
            _pdf_safe(f"AEGIS Personal Digital Safety Intelligence - Page {self.page_no()}/{{nb}}"),
            align="C"
        )


def _write_wrapped(pdf: AegisReportPDF, height: float, text: str) -> None:
    """Write wrapped text safely from the left margin using full effective page width."""
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, height, _pdf_safe(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)


def generate_security_report_pdf(
    summary: Dict[str, Any],
    recommendations: List[Dict[str, Any]],
    unresolved_findings: Optional[List[Dict[str, Any]]] = None,
    ml_metrics: Optional[Dict[str, Any]] = None,
    report_title: str = "AEGIS Personal Digital Safety Executive Summary"
) -> bytes:
    """Generate a complete AEGIS PDF report and return raw PDF bytes."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pdf = AegisReportPDF(generated_at=generated_at)
    pdf.alias_nb_pages()
    pdf.add_page()

    # Title & Executive Summary
    pdf.set_font("Helvetica", "B", 14)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, _pdf_safe(report_title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(71, 85, 105)
    _write_wrapped(
        pdf,
        5,
        "Scoring Convention: AEGIS reports a 0-100 Safety Score where higher scores indicate "
        "stronger security posture (75-100 = LOW Risk, 50-74 = MEDIUM Risk, 0-49 = HIGH Risk)."
    )
    pdf.ln(3)

    # KPI Summary Box
    overall_score = summary.get("overall_score")
    score_str = f"{overall_score}/100" if overall_score is not None else "Unassessed"
    risk_tier = summary.get("risk_level", "UNASSESSED")
    coverage = summary.get("coverage_percent", 0)
    confirmed = summary.get("confirmed_observations_count", 0)
    self_rep = summary.get("self_reported_count", 0)

    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(203, 213, 225)
    box_y = pdf.get_y()
    pdf.rect(14, box_y, 182, 22, style="DF")

    pdf.set_xy(18, box_y + 3)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(62, 6, _pdf_safe(f"Overall Safety Score: {score_str}"))
    pdf.cell(56, 6, _pdf_safe(f"Risk Tier: {risk_tier}"))
    pdf.cell(56, 6, _pdf_safe(f"Coverage: {coverage}%"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_x(18)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(51, 65, 85)
    pdf.cell(62, 6, _pdf_safe(f"Pillars Assessed: {summary.get('assessed_count', 0)}/{summary.get('total_categories', 4)}"))
    pdf.cell(56, 6, _pdf_safe(f"Automated Scans: {confirmed}"))
    pdf.cell(56, 6, _pdf_safe(f"Self-Reported: {self_rep}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    pdf.set_xy(pdf.l_margin, box_y + 26)

    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(30, 41, 59)
    _write_wrapped(pdf, 5, summary.get("explanation", ""))
    pdf.ln(4)

    # Section 1: Module-Wise Results Table
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, "1. Module-Wise Security Breakdown", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    col_widths = [56, 28, 30, 44, 24]
    headers = ["Security Pillar", "Score", "Risk Tier", "Source Type", "Status"]

    pdf.set_fill_color(15, 23, 42)
    pdf.set_text_color(248, 250, 252)
    pdf.set_font("Helvetica", "B", 9)
    for w, h in zip(col_widths, headers):
        pdf.cell(w, 8, h, border=1, fill=True)
    pdf.ln()

    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(30, 41, 59)
    for idx, p in enumerate(summary.get("category_breakdowns", [])):
        fill = idx % 2 == 1
        if fill:
            pdf.set_fill_color(248, 250, 252)
        s_val = f"{p['score']}/100" if p.get("score") is not None else "N/A"
        src = str(p.get("assessment_type", "NONE")).replace("_", " ").title()
        row = [
            _pdf_safe(p.get("category", "")),
            _pdf_safe(s_val),
            _pdf_safe(p.get("risk_level", "UNASSESSED")),
            _pdf_safe(src),
            _pdf_safe(p.get("status", "UNASSESSED")),
        ]
        for w, val in zip(col_widths, row):
            pdf.cell(w, 7, val, border=1, fill=fill)
        pdf.ln()

    pdf.ln(5)

    # Section 2: Identified Risks & Findings
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, "2. Identified Risks & Findings", new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(30, 41, 59)

    has_findings = False
    for p in summary.get("category_breakdowns", []):
        cat_findings = p.get("findings") or []
        if cat_findings:
            has_findings = True
            pdf.set_font("Helvetica", "B", 10)
            pdf.set_text_color(8, 145, 178)
            pdf.cell(
                0,
                6,
                _pdf_safe(f"{p['category']} ({p.get('risk_level', 'UNKNOWN')})"),
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT
            )
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(51, 65, 85)
            for f in cat_findings[:10]:
                _write_wrapped(pdf, 4.8, f"  * {f}")
            pdf.ln(1.5)

    if unresolved_findings:
        has_findings = True
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_text_color(185, 28, 28)
        pdf.cell(
            0,
            6,
            _pdf_safe(f"Open Unresolved Findings Tracker ({len(unresolved_findings)} item(s))"),
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT
        )
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(51, 65, 85)
        for item in unresolved_findings[:15]:
            _write_wrapped(
                pdf,
                4.8,
                f"  * [{item.get('severity', 'MEDIUM')}] ({item.get('category', '')}) {item.get('title', '')}"
            )
        pdf.ln(2)

    if not has_findings:
        _write_wrapped(
            pdf,
            5,
            "No findings recorded yet. Run and save one or more assessment modules to populate findings."
        )
        pdf.ln(2)

    # Section 3: Prioritized Recommendations
    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 8, "3. Prioritized Remediation Plan", new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    if recommendations:
        for idx, rec in enumerate(recommendations[:20], start=1):
            pri = rec.get("priority", "MEDIUM")
            status_tag = rec.get("resolution_status", "ACTIVE")
            pdf.set_font("Helvetica", "B", 9.5)
            if pri == "HIGH":
                pdf.set_text_color(185, 28, 28)
            elif pri == "MEDIUM":
                pdf.set_text_color(180, 83, 9)
            else:
                pdf.set_text_color(4, 120, 87)
            _write_wrapped(
                pdf,
                5,
                f"{idx}. [PRIORITY {pri} | {status_tag}] {rec.get('category', 'General')} - {rec.get('action', '')}"
            )
            if rec.get("finding"):
                pdf.set_font("Helvetica", "", 8.5)
                pdf.set_text_color(71, 85, 105)
                _write_wrapped(pdf, 4.5, f"    Finding: {rec['finding']}")
            pdf.ln(1)
    else:
        pdf.set_font("Helvetica", "", 9.5)
        pdf.set_text_color(51, 65, 85)
        _write_wrapped(pdf, 5, "No active remediation actions required based on currently assessed controls.")

    # Section 4: Optional ML Benchmark Summary
    if ml_metrics:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 12)
        pdf.set_text_color(15, 23, 42)
        pdf.cell(
            0,
            8,
            "4. ML Risk Classifier Summary (AAPR Synthetic Benchmark)",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT
        )
        pdf.set_font("Helvetica", "", 9)
        pdf.set_text_color(51, 65, 85)
        _write_wrapped(
            pdf,
            5,
            f"Model: RandomForestClassifier (100 trees, max_depth=5) evaluated on {ml_metrics.get('test_samples', 60)} "
            f"held-out synthetic benchmark profiles. Accuracy: {round(ml_metrics.get('accuracy', 0)*100, 1)}%, "
            f"Precision: {round(ml_metrics.get('precision', 0)*100, 1)}%, "
            f"Recall: {round(ml_metrics.get('recall', 0)*100, 1)}%, "
            f"F1-Score: {round(ml_metrics.get('f1_score', 0)*100, 1)}%."
        )

    # Section 5: Assessment Limitations & Scope
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 12)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(
        0,
        8,
        "5. Assessment Limitations & Scope",
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT
    )
    pdf.set_font("Helvetica", "", 9)
    pdf.set_text_color(71, 85, 105)
    limitations = [
        "Non-elevated Windows inspection: Checks restricted by OS permissions (e.g., BitLocker without admin rights) are reported as UNKNOWN and never assumed secure.",
        "Browser extension scope: Automated local manifest scanning supports readable Chromium profiles (Edge, Chrome, Brave). Non-Chromium browsers require manual manifest.json review.",
        "Self-reported modules: Account Security and PermissionGuard rely on user-supplied selections; AEGIS never collects or stores actual passwords.",
        "ML boundary: The Random Forest + SHAP model evaluates static permission-purpose patterns on a synthetic academic benchmark and complements (never replaces) deterministic rules."
    ]
    for lim in limitations:
        _write_wrapped(pdf, 4.6, f"  * {lim}")

    return bytes(pdf.output())
