import os
from pathlib import Path

from fpdf import FPDF
from PIL import Image

from config import DATA_DIR
from utils.findings import build_report
from utils import branding


def _clean(value):
    # The built-in PDF fonts only cover Latin-1.
    text = str(value)
    for old, new in (("\u2018", "'"), ("\u2019", "'"), ("\u201c", '"'), ("\u201d", '"'), ("\u2013", "-"), ("\u2014", "-")):
        text = text.replace(old, new)
    return text.encode("latin-1", "replace").decode("latin-1")


LOGOS = Path(__file__).resolve().parent.parent / "static" / "report"
COLORS = {"Critical": (153, 27, 27), "High": (194, 65, 12), "Medium": (161, 98, 7),
          "Low": (29, 78, 216), "Info": (75, 85, 99), "Unrated": (75, 85, 99)}


class Report(FPDF):
    prepared_by = ""

    def header(self):
        if self.page_no() == 1:
            return
        self.image(str(LOGOS / "openvulnscan.png"), 10, 6, 22)
        self.set_font("Arial", "", 8)
        self.cell(0, 6, "Confidential - Vulnerability Assessment Report", 0, 1, "R")
        self.ln(14)

    def footer(self):
        self.set_y(-12)
        self.set_font("Arial", "", 8)
        by = f"Prepared by {self.prepared_by} - " if self.prepared_by else ""
        self.cell(0, 6, _clean(f"{by}Page {self.page_no()}"), 0, 0, "C")


def generate_scan_report(scan):
    if not scan:
        return None
    report = build_report(scan)
    targets = ", ".join(report["targets"])
    brand = branding.load()
    pdf = Report()
    pdf.prepared_by = brand["prepared_by"]
    pdf.set_auto_page_break(True, 18)

    def line(text, size=10, style="", color=(0, 0, 0), align="L"):
        pdf.set_font("Arial", style, size)
        pdf.set_text_color(*color)
        pdf.multi_cell(0, size * 0.55, _clean(text), 0, align)
        pdf.set_text_color(0, 0, 0)

    def heading(text):
        if pdf.get_y() > 250:
            pdf.add_page()
        pdf.ln(4)
        line(text, 14, "B")
        pdf.ln(1)

    def day(value):
        return value.strftime("%Y-%m-%d %H:%M UTC") if value else "Not recorded"

    # Cover
    pdf.add_page()
    if brand["logo"]:
        with Image.open(brand["logo"]) as image:
            width, height = image.size
        scale = min(70 / width, 45 / height)
        pdf.image(str(brand["logo"]), (210 - width * scale) / 2, 30, width * scale, height * scale)
    pdf.set_y(90)
    line("Vulnerability Assessment Report", 22, "B", align="C")
    pdf.ln(4)
    line(targets, 13, align="C")
    line(day(scan.completed_at or scan.started_at), 11, align="C")
    pdf.ln(8)
    if brand["prepared_by"]:
        line(f"Prepared by {brand['prepared_by']}", 12, "B", align="C")
    line("Confidential. For the intended recipient only.", 9, align="C")
    pdf.image(str(LOGOS / "openvulnscan.png"), 80, 210, 50)

    pdf.add_page()
    heading("Executive summary")
    total = len(report["issues"])
    line(f"The automated assessment of {targets} recorded {total} finding(s) across {len(report['hosts'])} host(s). "
         "Findings based on version matching should be confirmed before remediation is treated as urgent.")
    if scan.status != "completed":
        line(f"The scan status is '{scan.status}', so these results are incomplete.", style="B")
    pdf.ln(2)
    for name, count in report["counts"].items():
        line(f"{name}: {count}", 11, "B", COLORS[name])
    if total:
        pdf.ln(2)
        line("Highest priority", 11, "B")
        for issue in report["issues"][:3]:
            line(f"- {issue['severity']}: {issue['id']} on {', '.join(issue['affected'])}")
    if report["unassessed"]:
        pdf.ln(2)
        line(f"{report['unassessed']} open service(s) could not be assessed for known vulnerabilities and need manual review.")

    heading("Scope and method")
    line(f"Targets: {targets}")
    line(f"Started: {day(scan.started_at)}    Completed: {day(scan.completed_at)}")
    web = any(h["web"] for h in report["hosts"])
    line("Method: OWASP ZAP web application scan." if web else
         "Method: Nmap port and service detection with version-based vulnerability matching.")
    scanned = sorted({h["scanned"] for h in report["hosts"] if h["scanned"]})
    if not web:
        line("Ports tested: " + ("; ".join(scanned) or "not recorded"))
    line("Limitations: results reflect the time of testing and the ports or pages reached. Only confirmed open ports "
         "are listed; UDP ports that did not reply may still be open. No findings does not mean a system is free of vulnerabilities.")

    heading("Findings")
    if not total:
        line("No findings are included. See hosts and services for anything not assessed.")
    for number, issue in enumerate(report["issues"], 1):
        if pdf.get_y() > 240:
            pdf.add_page()
        score = f" (CVSS {issue['score']})" if issue["score"] is not None else ""
        line(f"{number}. {issue['severity']}{score}: {issue['id']}", 11, "B", COLORS[issue["severity"]])
        for label, text in (("Affected", ", ".join(issue["affected"])), ("Description", issue["title"]),
                            ("Evidence", "; ".join(issue["evidence"])),
                            ("Remediation", issue["remediation"] or "Check the vendor advisory and update the affected software."),
                            ("Analyst note", issue.get("note", ""))):
            if text:
                line(label, 9, "B")
                line(text[:1500])
        pdf.ln(3)

    heading("Hosts and services")
    for host in report["hosts"]:
        line(" ".join(filter(None, [host["host"], host["hostname"], host["os"]])), 11, "B")
        if host["web"]:
            line("Web application scan")
        elif not host["services"]:
            line("No open ports detected in the scanned range")
        for s in host["services"]:
            product = " ".join(filter(None, [s.get("product"), s.get("version")])) or "version not identified"
            line(f"{s['port']}/{s.get('protocol', 'tcp')} {s.get('service', '')} - {product} - {s.get('assessment', '')}")

    if report["excluded"]:
        heading("Excluded after analyst review")
        for issue in report["excluded"]:
            line(f"{issue['id']} ({', '.join(issue['affected'])}): {issue['note'] or 'marked as false positive'}")

    filename = os.path.join(DATA_DIR, f"scan_{scan.id}_report.pdf")
    pdf.output(filename)
    return filename
