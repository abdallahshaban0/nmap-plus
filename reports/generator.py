"""
reports/generator.py
Generates HTML (and optionally PDF) reports from scan records.
"""

import os
import tempfile
from datetime import datetime
from jinja2 import Environment, FileSystemLoader


TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "..", "templates")
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "reports")
os.makedirs(OUTPUT_DIR, exist_ok=True)

RISK_COLOR = {
    "Critical": "#ef4444",
    "High": "#f97316",
    "Medium": "#eab308",
    "Low": "#3b82f6",
    "Info": "#6b7280",
}


class ReportGenerator:

    def __init__(self):
        self.env = Environment(loader=FileSystemLoader(TEMPLATE_DIR))
        self.env.globals["risk_color"] = lambda r: RISK_COLOR.get(r, "#6b7280")
        self.env.globals["now"] = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

    def generate_html(self, scan: dict) -> str:
        template = self.env.get_template("report_export.html")
        html = template.render(scan=scan)
        path = os.path.join(OUTPUT_DIR, f"report_{scan['id'][:8]}.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        return path

    def generate_pdf(self, scan: dict) -> str:
        try:
            from weasyprint import HTML as WP_HTML
        except ImportError:
            raise ImportError("weasyprint is not installed. Run: pip install weasyprint")

        html_path = self.generate_html(scan)
        pdf_path = html_path.replace(".html", ".pdf")
        WP_HTML(filename=html_path).write_pdf(pdf_path)
        return pdf_path
